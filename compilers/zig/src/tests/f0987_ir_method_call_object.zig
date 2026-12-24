//! F-0987 (rule S4 of ir/ref_scope.zig): on `--ir` the object of a
//! `method_call` must be bound to `@this` and to nothing else in its method.
//! Stack lowering drops the slot of that name before it inlines the call.
//!
//! The cases are the shared corpus
//! conformance/negatives/ir-method-call-object-cases.json, which
//! conformance/negatives/ir-method-call-object.test.ts runs through every CLI.

const std = @import("std");
const json_parser = @import("../ir/json.zig");
const ref_scope = @import("../ir/ref_scope.zig");
const ec_optimizer = @import("../passes/ec_optimizer.zig");
const required_fields = @import("../ir/required_fields.zig");

const corpus_path = "../../conformance/negatives/ir-method-call-object-cases.json";

fn check(a: std.mem.Allocator, case: std.json.Value) !void {
    const src = try std.json.Stringify.valueAlloc(a, case.object.get("ir").?, .{});
    const program = try json_parser.parseANFProgram(a, src);
    try ref_scope.check(a, program.properties, program.methods);
    // As main.zig does: the EC optimizer names bindings of its own.
    const optimized = try ec_optimizer.optimize(a, program);
    try ref_scope.checkObjects(a, optimized.properties, optimized.methods);
}

test "F-0987: a method_call object that is not bound to @this only is refused" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, corpus_path, a, .limited(4 * 1024 * 1024));
    const corpus = try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{});

    const cases = corpus.object.get("cases").?.array.items;
    try std.testing.expect(cases.len >= 15);
    for (cases) |c| {
        try std.testing.expectError(error.RefScopeViolation, check(a, c));
        try std.testing.expectEqualStrings(
            c.object.get("error").?.string,
            required_fields.lastDiagnostic() orelse return error.NoDiagnostic,
        );
    }
    for (corpus.object.get("accept").?.array.items) |c| try check(a, c);
}
