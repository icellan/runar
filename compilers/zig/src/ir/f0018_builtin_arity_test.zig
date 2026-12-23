//! F-0018 — builtin call arity on the `--ir` path (builtin_arity.zig).
//!
//! The source path counts arguments in `passes/typecheck.zig`; these cases go
//! through `parseANFProgram`, which is reached only from the IR loader. The
//! cross-tier gate (same words in all seven tiers, and the Rabin attack this
//! closes) is `conformance/negatives/ir-rabin-key-provenance.test.ts`.
//!
//! Proves: a surplus or missing argument is refused with the shared
//! diagnostic at top level, in an if-arm and in a loop body; the two-count
//! and rule-based builtins accept every count they take; an unknown name is
//! left alone. Does NOT prove the table agrees with the peers' tables (that
//! is the cross-tier test's job, on the names it samples).

const std = @import("std");
const testing = std.testing;
const json = @import("json.zig");

/// One public method: `call` is the JSON of the binding under test, spliced
/// between three parameter loads and a terminal assert.
fn irJson(allocator: std.mem.Allocator, call: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"Arity","properties":[],"methods":[{{"name":"unlock","params":[{{"name":"a","type":"ByteString"}},{{"name":"ok","type":"boolean"}}],"isPublic":true,"body":[{{"name":"t0","value":{{"kind":"load_param","name":"a"}}}},{{"name":"t1","value":{{"kind":"load_param","name":"ok"}}}},{s},{{"name":"t9","value":{{"kind":"assert","value":"t1"}}}}]}}]}}
    , .{call});
}

fn expectAccepted(call: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    _ = try json.parseANFProgram(arena.allocator(), try irJson(arena.allocator(), call));
}

fn expectRefused(call: []const u8, message: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const src = try irJson(arena.allocator(), call);
    try testing.expectError(error.BuiltinArityMismatch, json.parseANFProgram(arena.allocator(), src));
    try testing.expectEqualStrings(message, json.required_fields.lastDiagnostic().?);
}

test "control: a builtin call with its own arity is accepted" {
    try expectAccepted(
        \\{"name":"x","value":{"kind":"call","func":"sha256","args":["t0"]}}
    );
}

test "a surplus argument is refused" {
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"ecPointX","args":["t0","t0"]}}
    , "IR validation: method unlock binding x calls ecPointX() with 2 argument(s); it takes 1");
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"verifyRabinSig","args":["t0","t0","t0","t0","t0"]}}
    , "IR validation: method unlock binding x calls verifyRabinSig() with 5 argument(s); it takes 4");
}

test "a missing argument is refused" {
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"cat","args":["t0"]}}
    , "IR validation: method unlock binding x calls cat() with 1 argument(s); it takes 2");
}

test "a surplus argument is refused inside an if-arm and a loop body" {
    try expectRefused(
        \\{"name":"x","value":{"kind":"if","cond":"t1","then":[],"else":[{"name":"y","value":{"kind":"call","func":"len","args":["t0","t0"]}}]}}
    , "IR validation: method unlock binding y calls len() with 2 argument(s); it takes 1");
    try expectRefused(
        \\{"name":"x","value":{"kind":"loop","count":2,"iterVar":"i","body":[{"name":"y","value":{"kind":"call","func":"len","args":["t0","t0"]}}]}}
    , "IR validation: method unlock binding y calls len() with 2 argument(s); it takes 1");
}

test "a builtin with two allowed counts takes both and no third" {
    try expectAccepted(
        \\{"name":"x","value":{"kind":"call","func":"assert","args":["t1"]}}
    );
    try expectAccepted(
        \\{"name":"x","value":{"kind":"call","func":"assert","args":["t1","t0"]}}
    );
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"assert","args":["t1","t0","t0"]}}
    , "IR validation: method unlock binding x calls assert() with 3 argument(s); it takes 1 or 2");
}

test "merkleRootPoseidon2KB follows its 8*depth + 10 rule" {
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"merkleRootPoseidon2KB","args":["t0"]}}
    , "IR validation: method unlock binding x calls merkleRootPoseidon2KB() with 1 argument(s); it takes at least 10 arguments (8 leaf + index + depth)");
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"merkleRootPoseidon2KB","args":["t0","t0","t0","t0","t0","t0","t0","t0","t0","t0","t0"]}}
    , "IR validation: method unlock binding x calls merkleRootPoseidon2KB() with 11 argument(s); it takes 8*depth + 10 arguments");
}

test "a name outside the table is not this rule's business" {
    try expectAccepted(
        \\{"name":"x","value":{"kind":"call","func":"notABuiltin","args":["t0","t0","t0"]}}
    );
}

// F-0410: the compiler's own intrinsics are not in the signature table, so the
// rule above skipped them.
test "a compiler intrinsic takes exactly its own count" {
    try expectAccepted(
        \\{"name":"x","value":{"kind":"call","func":"computeStateOutputHash","args":["t0","t0"]}}
    );
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"computeStateOutput","args":[]}}
    , "IR validation: method unlock binding x calls computeStateOutput() with 0 argument(s); it takes 3");
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"computeStateOutput","args":["t0","t0","t0","t0"]}}
    , "IR validation: method unlock binding x calls computeStateOutput() with 4 argument(s); it takes 3");
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"computeStateOutputHash","args":["t0","t0","t0"]}}
    , "IR validation: method unlock binding x calls computeStateOutputHash() with 3 argument(s); it takes 2");
    try expectRefused(
        \\{"name":"x","value":{"kind":"call","func":"__array_access","args":["t0"]}}
    , "IR validation: method unlock binding x calls __array_access() with 1 argument(s); it takes 2");
}
