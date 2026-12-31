//! Rule S5 of ir/ref_scope.zig: on `--ir` an `if` that lists results must list
//! every property its arms write. Every tier dropped an unlisted write and compiled
//! a script that accepted the old value.
//!
//! The cases are the shared corpus conformance/negatives/ir-if-results-cases.json,
//! which conformance/negatives/ir-if-results.test.ts runs through every CLI.

const std = @import("std");
const json_parser = @import("../ir/json.zig");
const ref_scope = @import("../ir/ref_scope.zig");
const required_fields = @import("../ir/required_fields.zig");
const stack_lower = @import("../passes/stack_lower.zig");

const corpus_path = "../../conformance/negatives/ir-if-results-cases.json";

fn check(a: std.mem.Allocator, case: std.json.Value) !void {
    const src = try std.json.Stringify.valueAlloc(a, case.object.get("ir").?, .{});
    const program = try json_parser.parseANFProgram(a, src);
    try ref_scope.check(a, program.properties, program.methods);
    // As main.zig does: the rule runs after stack lowering, which accepts every case.
    _ = try stack_lower.lower(a, program);
    try ref_scope.checkIfResults(a, program.properties, program.methods);
}

test "an if whose results do not list a property its arms write is refused on --ir" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, corpus_path, a, .limited(4 * 1024 * 1024));
    const corpus = try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{});

    const cases = corpus.object.get("cases").?.array.items;
    try std.testing.expect(cases.len >= 10);
    for (cases) |c| {
        try std.testing.expectError(error.RefScopeViolation, check(a, c));
        try std.testing.expectEqualStrings(
            c.object.get("error").?.string,
            required_fields.lastDiagnostic() orelse return error.NoDiagnostic,
        );
    }
    for (corpus.object.get("accept").?.array.items) |c| try check(a, c);
}
