//! F-0404: a Merkle depth is the integer literal bound to it, never a stale
//! one. This tier searched the enclosing method body for the first binding of
//! the depth's name, so a rebinding, or a loop body's own binding, compiled the
//! earlier literal.
//!
//! Proves: lowering refuses a depth name bound again to a parameter, one a loop
//! body reads from outside, and one an `if` binds in between, and compiles a
//! depth bound again to another literal.
//! Does not prove: the emitted bytes or the other tiers
//! (conformance/negatives/f0404-merkle-depth-binding-parity.test.ts).

const std = @import("std");
const stack_lower = @import("../passes/stack_lower.zig");
const json_parser = @import("../ir/json.zig");

const load_args =
    \\{"name":"l","value":{"kind":"load_param","name":"leaf"}},
    \\{"name":"p","value":{"kind":"load_param","name":"proof"}},
    \\{"name":"i","value":{"kind":"load_param","name":"idx"}},
;
const call_and_check =
    \\{"name":"m","value":{"kind":"call","func":"merkleRootSha256","args":["l","p","i","d"]}},
    \\{"name":"w","value":{"kind":"load_param","name":"root"}},
    \\{"name":"q","value":{"kind":"bin_op","op":"===","left":"m","right":"w","result_type":"bytes"}},
    \\{"name":"a","value":{"kind":"assert","value":"q"}}
;

fn lowerBody(body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ir = try std.mem.concat(a, u8, &.{
        \\{"contractName":"M","parentClass":"SmartContract","properties":[],"methods":[{"name":"go","isPublic":true,"params":[
        \\{"name":"leaf","type":"ByteString"},{"name":"proof","type":"ByteString"},{"name":"idx","type":"bigint"},{"name":"root","type":"ByteString"}],"body":[
        ,
        body,
        "]}]}",
    });
    _ = try stack_lower.lower(a, try json_parser.parseANFProgram(a, ir));
}

fn expectRefused(body: []const u8) !void {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    try std.testing.expectError(error.MerkleDepthOutOfRange, lowerBody(body));
}

test "F-0404: a depth name bound again to another literal compiles" {
    try lowerBody(load_args ++
        \\{"name":"d","value":{"kind":"load_const","value":65}},
        \\{"name":"d","value":{"kind":"load_const","value":2}},
    ++ call_and_check);
}

test "F-0404: a depth name bound again to a parameter is refused" {
    try expectRefused(load_args ++
        \\{"name":"d","value":{"kind":"load_const","value":9}},
        \\{"name":"d","value":{"kind":"load_param","name":"idx"}},
    ++ call_and_check);
}

test "F-0404: a loop body does not read a depth bound outside it" {
    try expectRefused(
        \\{"name":"d","value":{"kind":"load_const","value":4}},
        \\{"name":"lp","value":{"kind":"loop","count":2,"start":0,"step":1,"iterVar":"k","body":[
    ++ load_args ++ call_and_check ++
        \\]}},
        \\{"name":"e","value":{"kind":"load_const","value":true}},
        \\{"name":"f","value":{"kind":"assert","value":"e"}}
    );
}

test "F-0404: a depth name bound by an if in between is refused" {
    try expectRefused(load_args ++
        \\{"name":"d","value":{"kind":"load_const","value":4}},
        \\{"name":"c","value":{"kind":"load_const","value":true}},
        \\{"name":"f","value":{"kind":"if","cond":"c","then":[{"name":"d","value":{"kind":"load_const","value":5}}],"else":[{"name":"d","value":{"kind":"load_const","value":6}}],"results":["d"]}},
    ++ call_and_check);
}
