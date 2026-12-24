//! F-0409 (CL-BUG-067) — an `--ir` private method whose parameter has the
//! name of a property is refused (`ref_scope.check`, rule S3).
//!
//! Inlining pushes a helper's argument under the parameter's name, and
//! `load_prop` / `load_param` resolve by name, so `this.count` inside a helper
//! with a parameter `count` read the argument: all seven tiers compiled the
//! hand-written IR, committing 2d instead of count + d. Every frontend binds
//! such a parameter as `count@local` (N-016); S3 is that rule on the `--ir`
//! boundary. The constructor is exempt.
//!
//! WHAT THESE TESTS PROVE: a helper parameter named like a mutable or a
//! readonly property is refused with `RefScopeViolation` and the shared
//! sentence; the `@local` spelling, an unrelated name, and constructor
//! parameters named like properties still pass.
//!
//! WHAT THEY DO NOT PROVE: the CLI output (the cross-tier gate
//! `conformance/negatives/f0409-ir-helper-param-property-name-parity.test.ts`
//! covers that).

const std = @import("std");
const json_parser = @import("../ir/json.zig");
const ref_scope = @import("../ir/ref_scope.zig");
const required_fields = @import("../ir/required_fields.zig");

/// Stateless: readonly property `k`, constructor(k), helper h(<p>) returning
/// `this.k + <p>`, public unlock(d, want) asserting h(d) === want.
fn helperIr(allocator: std.mem.Allocator, p: []const u8) ![]const u8 {
    return std.fmt.allocPrint(allocator,
        \\{{"contractName":"HPRo","parentClass":"SmartContract","properties":[{{"name":"k","type":"bigint","readonly":true}}],"methods":[{{"name":"constructor","isPublic":false,"params":[{{"name":"k","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_param","name":"k"}}}},{{"name":"t1","value":{{"kind":"call","func":"super","args":["t0"]}}}},{{"name":"t2","value":{{"kind":"load_param","name":"k"}}}},{{"name":"t3","value":{{"kind":"update_prop","name":"k","value":"t2"}}}}]}},{{"name":"h","isPublic":false,"params":[{{"name":"{s}","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_prop","name":"k"}}}},{{"name":"t1","value":{{"kind":"load_param","name":"{s}"}}}},{{"name":"t2","value":{{"kind":"bin_op","op":"+","left":"t0","right":"t1"}}}}]}},{{"name":"unlock","isPublic":true,"params":[{{"name":"d","type":"bigint"}},{{"name":"want","type":"bigint"}}],"body":[{{"name":"t0","value":{{"kind":"load_param","name":"d"}}}},{{"name":"t1","value":{{"kind":"method_call","object":"this","method":"h","args":["t0"]}}}},{{"name":"t2","value":{{"kind":"load_param","name":"want"}}}},{{"name":"t3","value":{{"kind":"bin_op","op":"===","left":"t1","right":"t2"}}}},{{"name":"t4","value":{{"kind":"assert","value":"t3"}}}}]}}]}}
    , .{ p, p });
}

fn check(p: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const program = try json_parser.parseANFProgram(a, try helperIr(a, p));
    try ref_scope.check(a, program.properties, program.methods);
}

test "F-0409: a helper parameter named like a property is refused" {
    try std.testing.expectError(error.RefScopeViolation, check("k"));
    const msg = required_fields.lastDiagnostic() orelse return error.NoDiagnostic;
    try std.testing.expectEqualStrings(
        "IR validation: method 'h': parameter 'k' has the name of a property; " ++
            "stack lowering resolves this.k by name and would read the argument, so the frontends bind it as 'k@local'",
        msg,
    );
}

test "F-0409 control: the @local spelling and an unrelated name pass; the constructor is exempt" {
    try check("k@local");
    try check("x");
}

/// Public unlock(d) whose loop variable is `<iter>` and whose binding is `<bind>`; readonly property `k`.
fn checkLocals(iter: []const u8, bind: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const src = try std.fmt.allocPrint(a,
        \\{{"contractName":"L","parentClass":"SmartContract","properties":[{{"name":"k","type":"bigint","readonly":true}}],"methods":[{{"name":"unlock","isPublic":true,"params":[{{"name":"d","type":"bigint"}}],"body":[{{"name":"l","value":{{"kind":"loop","count":1,"iterVar":"{s}","start":0,"step":1,"body":[{{"name":"{s}","value":{{"kind":"load_const","value":1}}}}]}}}},{{"name":"t0","value":{{"kind":"load_param","name":"d"}}}},{{"name":"t1","value":{{"kind":"assert","value":"t0"}}}}]}}]}}
    , .{ iter, bind });
    const program = try json_parser.parseANFProgram(a, src);
    try ref_scope.checkLocals(a, program.properties, program.methods);
}

test "F-0987: a binding or loop variable named like a property is refused" {
    try std.testing.expectError(error.RefScopeViolation, checkLocals("i", "k"));
    try std.testing.expectEqualStrings(
        "IR validation: method 'unlock': binding 'k' has the name of a property; " ++
            "stack lowering resolves this.k by name and would read the binding, so the frontends bind it as 'k@local'",
        required_fields.lastDiagnostic() orelse return error.NoDiagnostic,
    );
    try std.testing.expectError(error.RefScopeViolation, checkLocals("k", "x"));
    try std.testing.expectEqualStrings(
        "IR validation: method 'unlock': loop variable 'k' has the name of a property; " ++
            "stack lowering resolves this.k by name and would read the loop variable, so the frontends bind it as 'k@local'",
        required_fields.lastDiagnostic() orelse return error.NoDiagnostic,
    );
    try checkLocals("i", "k@local");
}
