//! F-0408: an `--ir` program may not copy a PubKey parameter while its script
//! leaves out that parameter's width gate.
//!
//! Proves: checkIrPubKeyWidthGates refuses a key spliced by its own name, by a
//! helper's parameter name whatever its declared type, through a helper's
//! undeclared load, and through an operand whose own binding has no stack slot;
//! it accepts the load_param form (gated), a raw_script with inputs in the
//! method or a helper (gated), a key read by name that only checkSig consumes,
//! and the frontends' branch merge.
//! Does not prove: that main.zig calls it, or the other tiers
//! (conformance/negatives/f0408-ir-hidden-pubkey-read-parity.test.ts).

const std = @import("std");
const stack_lower = @import("../passes/stack_lower.zig");
const json_parser = @import("../ir/json.zig");
const required_fields = @import("../ir/required_fields.zig");

const tail =
    \\,{"name":"e0","value":{"kind":"load_const","value":"aa"}},
    \\{"name":"e1","value":{"kind":"bin_op","op":"!==","left":"t1","right":"e0","result_type":"bytes"}},
    \\{"name":"e2","value":{"kind":"assert","value":"e1"}}
;

fn check(helpers: []const u8, body: []const u8) !void {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ir = try std.mem.concat(a, u8, &.{
        \\{"contractName":"P","parentClass":"UnsafeSmartContract","properties":[],"methods":[
        ,
        helpers,
        \\{"name":"unlock","isPublic":true,"params":[{"name":"pk","type":"PubKey"},{"name":"sig","type":"Sig"}],"body":[
        ,
        body,
        tail,
        "]}]}",
    });
    try stack_lower.checkIrPubKeyWidthGates(a, try json_parser.parseANFProgram(a, ir));
}

fn expectRefused(helpers: []const u8, body: []const u8, site: []const u8) !void {
    try std.testing.expectError(error.PubKeyWidthGateHidden, check(helpers, body));
    const msg = required_fields.lastDiagnostic() orelse return error.NoDiagnostic;
    try std.testing.expect(std.mem.indexOf(u8, msg, site) != null);
}

test "F-0408: a key spliced by its own name is refused" {
    try expectRefused("",
        \\{"name":"t1","value":{"kind":"call","func":"cat","args":["pk","pk"]}}
    , "binding 't1' of method 'unlock'");
}

test "F-0408: a key spliced by a helper's parameter name is refused, whatever its type" {
    try expectRefused(
        \\{"name":"h","isPublic":false,"params":[{"name":"k","type":"ByteString"}],"body":[
        \\{"name":"h1","value":{"kind":"call","func":"cat","args":["k","k"]}}]},
    ,
        \\{"name":"t0","value":{"kind":"load_param","name":"pk"}},
        \\{"name":"t1","value":{"kind":"method_call","object":"this","method":"h","args":["t0"]}}
    , "binding 'h1' of method 'h'");
}

test "F-0408: a key a helper loads without declaring it is refused" {
    try expectRefused(
        \\{"name":"h","isPublic":false,"params":[],"body":[
        \\{"name":"h0","value":{"kind":"load_param","name":"a"}},
        \\{"name":"h1","value":{"kind":"call","func":"cat","args":["h0","h0"]}}]},
    ,
        \\{"name":"a","value":{"kind":"load_param","name":"pk"}},
        \\{"name":"t1","value":{"kind":"method_call","object":"this","method":"h","args":[]}}
    , "binding 'h1' of method 'h'");
}

test "F-0408: an operand whose own binding has no stack slot reaches the caller's" {
    // The caller's hidden slot has a reserved name since F-0987.
    try std.testing.expectError(error.ReservedName, check(
        \\{"name":"h","isPublic":false,"params":[],"body":[
        \\{"name":"pk","value":{"kind":"load_const","value":"aa"}},
        \\{"name":"c0","value":{"kind":"load_const","value":true}},
        \\{"name":"pk#@1","value":{"kind":"assert","value":"c0"}},
        \\{"name":"h1","value":{"kind":"call","func":"cat","args":["pk#@1","pk#@1"]}}]},
    ,
        \\{"name":"t1","value":{"kind":"method_call","object":"this","method":"h","args":[]}}
    ));
    try std.testing.expectEqualStrings(
        "'pk#@1' is reserved for compiler-generated names and cannot be used as an identifier",
        required_fields.lastDiagnostic() orelse return error.NoDiagnostic,
    );
    try expectRefused(
        \\{"name":"h","isPublic":false,"params":[{"name":"k","type":"PubKey"}],"body":[
        \\{"name":"z","value":{"kind":"load_const","value":"@ref:k"}},
        \\{"name":"h1","value":{"kind":"load_const","value":"aa"}}]},
    ,
        \\{"name":"t0","value":{"kind":"load_param","name":"pk"}},
        \\{"name":"tx","value":{"kind":"method_call","object":"this","method":"h","args":["t0"]}},
        \\{"name":"c0","value":{"kind":"load_const","value":true}},
        \\{"name":"z","value":{"kind":"assert","value":"c0"}},
        \\{"name":"t1","value":{"kind":"call","func":"cat","args":["z","z"]}}
    , "binding 't1' of method 'unlock'");
}

test "F-0408: a raw_script with inputs makes the key gated, so nothing is refused" {
    // The cat by name would be refused if the key had no gate.
    try check("",
        \\{"name":"t0","value":{"kind":"call","func":"cat","args":["pk","pk"]}},
        \\{"name":"t1","value":{"kind":"raw_script","bytes":"767e","in_arity":1,"out_arity":1}}
    );
    try check(
        \\{"name":"h","isPublic":false,"params":[],"body":[
        \\{"name":"h1","value":{"kind":"raw_script","bytes":"767e","in_arity":1,"out_arity":1}}]},
    ,
        \\{"name":"t0","value":{"kind":"call","func":"cat","args":["pk","pk"]}},
        \\{"name":"t1","value":{"kind":"method_call","object":"this","method":"h","args":[]}}
    );
    // One without inputs leaves the exemption alone.
    try expectRefused("",
        \\{"name":"t0","value":{"kind":"raw_script","bytes":"51","in_arity":0,"out_arity":1}},
        \\{"name":"t1","value":{"kind":"call","func":"cat","args":["pk","pk"]}}
    , "binding 't1' of method 'unlock'");
}

test "F-0408: a gated key, a verified key and a branch merge are accepted" {
    try check("",
        \\{"name":"t0","value":{"kind":"load_param","name":"pk"}},
        \\{"name":"t1","value":{"kind":"call","func":"cat","args":["t0","t0"]}}
    );
    try check("",
        \\{"name":"c0","value":{"kind":"load_const","value":true}},
        \\{"name":"t9","value":{"kind":"if","cond":"c0","results":["pk"],
        \\"then":[{"name":"__merge$0","value":{"kind":"load_const","value":"@ref:pk"}},{"name":"pk","value":{"kind":"load_const","value":"@ref:__merge$0"}}],
        \\"else":[{"name":"__merge$0","value":{"kind":"load_const","value":"@ref:pk"}},{"name":"pk","value":{"kind":"load_const","value":"@ref:__merge$0"}}]}},
        \\{"name":"t0","value":{"kind":"call","func":"checkSig","args":["sig","pk"]}},
        \\{"name":"t2","value":{"kind":"assert","value":"t0"}},
        \\{"name":"t1","value":{"kind":"load_const","value":"bb"}}
    );
}
