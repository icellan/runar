//! F-0209 (CL-BUG-398): `compile-ir` wrote `abi.constructor.params` from the
//! IR's `constructor` method, while `constructorSlots` index the properties.
//! No IR rule ties the two together, so an IR with the constructor params
//! swapped published an ABI [k, h] over slots [h, k], and an SDK put the
//! deployer's `k` into the hash slot.
//!
//! What this proves: for a constructor method with its params in order,
//! swapped, cut short, wrongly typed or missing, the ABI lists the properties
//! without an initial value, as the slots do; `pqPubKeyParams` indexes the same
//! list; every slot's paramIndex selects the ABI param of the property the
//! script reads there, initialized FixedArray leaves in between included; an
//! IR with an uninitialized FixedArray leaf is refused.
//! What it does NOT prove: agreement with the other six tiers. That is
//! conformance/negatives/f0209-ir-constructor-abi-parity.test.ts.

const std = @import("std");
const json_ir = @import("../ir/json.zig");
const types = @import("../ir/types.zig");
const emit = @import("../codegen/emit.zig");
const stack_lower = @import("../passes/stack_lower.zig");

const BODY =
    \\{"name":"go","isPublic":true,"params":[{"name":"p","type":"ByteString"},{"name":"x","type":"bigint"}],"body":[
    \\ {"name":"t0","value":{"kind":"load_param","name":"p"}},
    \\ {"name":"t1","value":{"kind":"call","func":"sha256","args":["t0"]}},
    \\ {"name":"t2","value":{"kind":"load_prop","name":"h"}},
    \\ {"name":"t3","value":{"kind":"bin_op","op":"===","left":"t1","right":"t2","result_type":"bytes"}},
    \\ {"name":"t4","value":{"kind":"assert","value":"t3"}},
    \\ {"name":"t5","value":{"kind":"load_param","name":"x"}},
    \\ {"name":"t6","value":{"kind":"load_prop","name":"k"}},
    \\ {"name":"t7","value":{"kind":"bin_op","op":">","left":"t5","right":"t6"}},
    \\ {"name":"t8","value":{"kind":"assert","value":"t7"}}]}
;

fn artifactOf(a: std.mem.Allocator, ir: []const u8) !std.json.Value {
    const program = try json_ir.parseANFProgram(a, ir);
    const text = try emit.emitArtifact(a, try stack_lower.lower(a, program), program);
    return (try std.json.parseFromSlice(std.json.Value, a, text, .{})).value;
}

/// The constructor params as `name:type,name:type`.
fn ctorParams(a: std.mem.Allocator, artifact: std.json.Value) ![]const u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    const params = artifact.object.get("abi").?.object.get("constructor").?.object.get("params").?.array;
    for (params.items, 0..) |p, i| {
        if (i > 0) try out.append(a, ',');
        try out.appendSlice(a, p.object.get("name").?.string);
        try out.append(a, ':');
        try out.appendSlice(a, p.object.get("type").?.string);
    }
    return out.toOwnedSlice(a);
}

test "F-0209: the constructor ABI lists the properties, whatever the IR constructor says" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ctors = [_][]const u8{
        \\{"name":"constructor","isPublic":false,"params":[{"name":"h","type":"Sha256"},{"name":"k","type":"bigint"}],"body":[]},
        ,
        \\{"name":"constructor","isPublic":false,"params":[{"name":"k","type":"bigint"},{"name":"h","type":"Sha256"}],"body":[]},
        ,
        \\{"name":"constructor","isPublic":false,"params":[{"name":"h","type":"Sha256"}],"body":[]},
        ,
        \\{"name":"constructor","isPublic":false,"params":[{"name":"h","type":"bigint"},{"name":"k","type":"bigint"}],"body":[]},
        ,
        "",
    };
    for (ctors) |ctor| {
        const ir = try std.mem.concat(a, u8, &.{
            \\{"contractName":"C","parentClass":"SmartContract","properties":[
            \\ {"name":"h","type":"Sha256","readonly":true},{"name":"k","type":"bigint","readonly":true}],"methods":[
            ,
            ctor,
            BODY,
            "]}",
        });
        const artifact = try artifactOf(a, ir);
        try std.testing.expectEqualStrings("h:Sha256,k:bigint", try ctorParams(a, artifact));
        const slots = artifact.object.get("constructorSlots").?.array;
        try std.testing.expectEqual(@as(usize, 2), slots.items.len);
        // Slot 0 is the operand compared with the hash: it must be h's.
        try std.testing.expectEqual(@as(i64, 0), slots.items[0].object.get("paramIndex").?.integer);
        try std.testing.expectEqual(@as(i64, 1), slots.items[1].object.get("paramIndex").?.integer);
    }
}

/// `arr__0`, `arr__1`, then h and k, with a method that reads all four, k last.
fn arrayIr(a: std.mem.Allocator, element_init: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a,
        \\{{"contractName":"C","parentClass":"SmartContract","properties":[
        \\ {{"name":"z","type":"bigint","readonly":true,"initialValue":7}},
        \\ {{"name":"arr__0","type":"bigint","readonly":true{0s},"syntheticArrayChain":[{{"base":"arr","index":0,"length":2}}]}},
        \\ {{"name":"arr__1","type":"bigint","readonly":true{0s},"syntheticArrayChain":[{{"base":"arr","index":1,"length":2}}]}},
        \\ {{"name":"h","type":"Sha256","readonly":true}},{{"name":"k","type":"bigint","readonly":true}}],"methods":[
        \\ {{"name":"go","isPublic":true,"params":[{{"name":"p","type":"ByteString"}},{{"name":"x","type":"bigint"}}],"body":[
        \\  {{"name":"t0","value":{{"kind":"load_param","name":"x"}}}},
        \\  {{"name":"t1","value":{{"kind":"load_prop","name":"arr__1"}}}},
        \\  {{"name":"t2","value":{{"kind":"bin_op","op":">","left":"t0","right":"t1"}}}},
        \\  {{"name":"t3","value":{{"kind":"assert","value":"t2"}}}},
        \\  {{"name":"t4","value":{{"kind":"load_param","name":"x"}}}},
        \\  {{"name":"t5","value":{{"kind":"load_prop","name":"k"}}}},
        \\  {{"name":"t6","value":{{"kind":"bin_op","op":">","left":"t4","right":"t5"}}}},
        \\  {{"name":"t7","value":{{"kind":"assert","value":"t6"}}}},
        \\  {{"name":"t8","value":{{"kind":"load_param","name":"p"}}}},
        \\  {{"name":"t9","value":{{"kind":"call","func":"sha256","args":["t8"]}}}},
        \\  {{"name":"t10","value":{{"kind":"load_prop","name":"h"}}}},
        \\  {{"name":"t11","value":{{"kind":"bin_op","op":"===","left":"t9","right":"t10","result_type":"bytes"}}}},
        \\  {{"name":"t12","value":{{"kind":"assert","value":"t11"}}}}]}}]}}
    , .{element_init});
}

test "F-0209: each slot's paramIndex selects the ABI param of the property read there" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const artifact = try artifactOf(a, try arrayIr(a, ",\"initialValue\":3"));
    try std.testing.expectEqualStrings("h:Sha256,k:bigint", try ctorParams(a, artifact));
    const params = artifact.object.get("abi").?.object.get("constructor").?.object.get("params").?.array;
    const slots = artifact.object.get("constructorSlots").?.array;
    // The script reads k, then h.
    const want = [_][]const u8{ "k", "h" };
    try std.testing.expectEqual(want.len, slots.items.len);
    for (slots.items, want) |slot, name| {
        const index: usize = @intCast(slot.object.get("paramIndex").?.integer);
        try std.testing.expectEqualStrings(name, params.items[index].object.get("name").?.string);
    }
}

test "F-0209: an IR with an uninitialized FixedArray leaf is refused" {
    const saved = std.testing.log_level;
    std.testing.log_level = .err;
    defer std.testing.log_level = saved;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectError(error.UninitializedFixedArrayProperty, artifactOf(a, try arrayIr(a, "")));
}

test "F-0209: pqPubKeyParams indexes the ABI's constructor params" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const artifact = try artifactOf(a,
        \\{"contractName":"C","parentClass":"SmartContract","properties":[
        \\ {"name":"n","type":"bigint","readonly":true},{"name":"pk","type":"ByteString","readonly":true}],"methods":[
        \\ {"name":"constructor","isPublic":false,"params":[{"name":"pk","type":"ByteString"},{"name":"n","type":"bigint"}],"body":[]},
        \\ {"name":"go","isPublic":true,"params":[{"name":"m","type":"ByteString"},{"name":"s","type":"ByteString"}],"body":[
        \\  {"name":"t0","value":{"kind":"load_param","name":"m"}},
        \\  {"name":"t1","value":{"kind":"load_param","name":"s"}},
        \\  {"name":"t2","value":{"kind":"load_prop","name":"pk"}},
        \\  {"name":"t3","value":{"kind":"call","func":"verifyWOTS","args":["t0","t1","t2"]}},
        \\  {"name":"t4","value":{"kind":"assert","value":"t3"}},
        \\  {"name":"t5","value":{"kind":"load_prop","name":"n"}},
        \\  {"name":"t6","value":{"kind":"bin_op","op":">","left":"t5","right":"t5"}},
        \\  {"name":"t7","value":{"kind":"assert","value":"t6"}}]}]}
    );
    const pq = artifact.object.get("pqPubKeyParams").?.array;
    try std.testing.expectEqual(@as(usize, 1), pq.items.len);
    try std.testing.expectEqualStrings("pk", pq.items[0].object.get("name").?.string);
    try std.testing.expectEqual(@as(i64, 1), pq.items[0].object.get("index").?.integer);
}
