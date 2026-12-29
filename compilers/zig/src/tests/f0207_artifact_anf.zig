//! F-0207 (CL-BUG-327): the ANF an artifact carries for the SDK interpreters.
//!
//! codegen/emit.zig writes it apart from the canonical writer in ir/json.zig,
//! and dropped fields that one writes: a loop's start and step, the
//! auto-injected-assert marker, array literal elements and more. An SDK replayed
//! a countdown loop as 0, 1, 2 and built a continuation the script refuses.
//!
//! What this proves: for contracts that use every node field, the artifact's
//! `anf` and the canonical writer's JSON hold the same fields and values, except
//! those named in DIFFERS. A field that only the canonical writer has fails here.
//! What it does NOT prove: agreement with the other six tiers. That is
//! conformance/negatives/f0207-artifact-anf-parity.test.ts.

const std = @import("std");
const types = @import("../ir/types.zig");
const json_ir = @import("../ir/json.zig");
const emit = @import("../codegen/emit.zig");

/// Fields the artifact has and --emit-ir does not: source locations, and the
/// type of a unary operand.
const DIFFERS = [_][]const u8{ "sourceLoc", "result_type" };

fn differs(key: []const u8) bool {
    for (DIFFERS) |d| if (std.mem.eql(u8, d, key)) return true;
    return false;
}

fn expectSame(want: std.json.Value, got: std.json.Value) error{TestUnexpectedResult}!void {
    switch (want) {
        .object => |w| {
            if (got != .object) return error.TestUnexpectedResult;
            var it = w.iterator();
            while (it.next()) |e| {
                const value = got.object.get(e.key_ptr.*) orelse {
                    std.debug.print("F-0207: the artifact has no '{s}'\n", .{e.key_ptr.*});
                    return error.TestUnexpectedResult;
                };
                expectSame(e.value_ptr.*, value) catch |err| {
                    std.debug.print("F-0207: in '{s}'\n", .{e.key_ptr.*});
                    return err;
                };
            }
            var other = got.object.iterator();
            while (other.next()) |e| if (w.get(e.key_ptr.*) == null and !differs(e.key_ptr.*)) {
                std.debug.print("F-0207: only the artifact has '{s}'\n", .{e.key_ptr.*});
                return error.TestUnexpectedResult;
            };
        },
        .array => |w| {
            if (got != .array or got.array.items.len != w.items.len) return error.TestUnexpectedResult;
            for (w.items, got.array.items) |a, b| try expectSame(a, b);
        },
        .string => |w| if (got != .string or !std.mem.eql(u8, w, got.string)) return error.TestUnexpectedResult,
        .integer => |w| if (got != .integer or w != got.integer) return error.TestUnexpectedResult,
        .bool => |w| if (got != .bool or w != got.bool) return error.TestUnexpectedResult,
        else => return error.TestUnexpectedResult,
    }
}

test "F-0207: the artifact's anf holds what the canonical writer writes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // One binding per ANF value kind, each optional field set.
    const Value = types.ANFValue;
    const none: []types.ANFBinding = &.{};
    var if_node: types.ANFIf = .{ .cond = "c", .then = none, .@"else" = none, .results = &.{ "x", "y" } };
    var down: types.ANFLoop = .{ .count = 3, .body = none, .iter_var = "i", .start = 10, .step = -1 };
    var far: types.ANFLoop = .{ .count = 1, .body = none, .iter_var = "i", .start = 9007199254740993 };
    const values = [_]Value{
        .{ .load_param = .{ .name = "x" } },
        .{ .load_prop = .{ .name = "x" } },
        .{ .load_const = .{ .value = .{ .integer = 5 } } },
        .{ .bin_op = .{ .op = "===", .left = "l", .right = "r", .result_type = "bytes" } },
        .{ .unary_op = .{ .op = "-", .operand = "o" } },
        .{ .call = .{ .func = "f", .args = &.{ "p", "q" } } },
        .{ .method_call = .{ .object = "this", .method = "m", .args = &.{"p"} } },
        .{ .@"if" = &if_node },
        .{ .loop = &down },
        .{ .loop = &far },
        .{ .assert = .{ .value = "v" } },
        .{ .assert = .{ .value = "v", .is_auto_injected_state_check = true } },
        .{ .update_prop = .{ .name = "n", .value = "v" } },
        .{ .get_state_script = {} },
        .{ .check_preimage = .{ .preimage = "p", .sighash_flag = 0x43, .binding_variant_all = true } },
        .{ .deserialize_state = .{ .preimage = "p" } },
        .{ .add_output = .{ .satoshis = "s", .state_values = &.{ "v", "w" }, .preimage = "p" } },
        .{ .add_output = .{ .satoshis = "s" } },
        .{ .add_raw_output = .{ .satoshis = "s", .script_bytes = "b" } },
        .{ .add_data_output = .{ .satoshis = "s", .script_bytes = "b" } },
        .{ .array_literal = .{ .elements = &.{ "e0", "e1" } } },
        .{ .raw_script = .{ .bytes = "51", .in_arity = 0, .out_arity = 1 } },
    };
    const kinds = comptime std.enums.values(std.meta.Tag(Value));
    var seen: [kinds.len]bool = @splat(false);
    const body = try a.alloc(types.ANFBinding, values.len);
    for (body, values, 0..) |*b, v, i| {
        b.* = .{ .name = try std.fmt.allocPrint(a, "t{d}", .{i}), .value = v };
        seen[@intFromEnum(std.meta.activeTag(v))] = true;
    }
    // A new ANF value kind must get a row above.
    for (kinds) |kind| {
        if (seen[@intFromEnum(kind)]) continue;
        std.debug.print("F-0207: no row for '{s}'\n", .{@tagName(kind)});
        return error.TestUnexpectedResult;
    }

    var props = [_]types.ANFProperty{
        .{ .name = "g__0", .type_name = "bigint", .readonly = false, .initial_value = .{ .integer = 1 }, .synthetic_array_chain = &.{.{ .base = "g", .index = 0, .length = 1 }} },
        .{ .name = "k", .type_name = "bigint", .readonly = true },
    };
    var methods = [_]types.ANFMethod{.{ .name = "go", .is_public = true, .body = body, .sighash_type = 0x43 }};
    const program: types.ANFProgram = .{ .contract_name = "C", .parent_class = .stateful_smart_contract, .properties = &props, .methods = &methods };

    const artifact = try emit.emitArtifact(a, .{ .methods = &.{}, .contract_name = "C" }, program);
    const got = (try std.json.parseFromSlice(std.json.Value, a, artifact, .{})).value.object.get("anf").?;
    const want = (try std.json.parseFromSlice(std.json.Value, a, try json_ir.serializeCanonicalJSON(a, program), .{})).value;
    try expectSame(want, got);
}
