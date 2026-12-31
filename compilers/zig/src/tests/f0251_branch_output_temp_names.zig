//! F-0251: An arm that emits three outputs joins them with two cat bindings, named
//! after the counter was already synced back to the method. The temporaries after
//! the `if` then reused one of those names (t33 in both), and the IR rule that
//! the injected scaffolding is bound exactly once refused the program. Only some
//! source routes run that rule, so the routes disagreed about this contract.
//!
//! Proves: this tier's own ANF for the contract is accepted by its IR loader.
//! Does not prove: the other tiers, or the script (the f0251 test in
//! conformance/negatives compares both across the seven tiers).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");
const json_parser = @import("../ir/json.zig");

const MIX =
    \\import { StatefulSmartContract, ByteString } from 'runar-lang';
    \\export class Mix extends StatefulSmartContract {
    \\  n: bigint;
    \\  constructor(n: bigint) { super(n); this.n = n; }
    \\  public go(c: boolean, d: ByteString) {
    \\    if (c) {
    \\      this.addOutput(1000n, this.n + 2n);
    \\      this.addDataOutput(0n, d);
    \\    } else {
    \\      this.addOutput(2000n, this.n + 5n);
    \\      this.addOutput(3000n, this.n + 6n);
    \\      this.addDataOutput(1n, d);
    \\    }
    \\  }
    \\}
    \\
;

test "F-0251: the IR loader accepts the ANF of an arm that emits three outputs" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var diag: compiler_api.Diagnostics = .{};
    const pipeline = try compiler_api.runPipeline(arena, MIX, "Mix.runar.ts", .{ .disable_constant_folding = true }, &diag);
    const json = try json_parser.serializeCanonicalJSON(arena, pipeline.program.?);
    _ = try json_parser.parseANFProgram(arena, json);
}
