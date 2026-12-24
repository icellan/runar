//! F-0637 (CL-BUG-408): `ctx.<method>()` on a StatefulContext handle, other
//! than the output intrinsics and getStateScript, is refused by typeCheck
//! with "unknown function 'ctx.<method>'", as in the six other tiers.
//!
//! The defect: typecheck.zig treated `ctx.bump()` (bump a contract method)
//! like `self.bump()`, so it type-checked; lowering then failed with
//! "SilentOpZeroRefused / StackLowerFailed", and the recursion check never
//! saw the call. ts, go, rust, python, ruby and java print "unknown function
//! 'ctx.bump'" for the audit probes CtxCall and RecCtx2.
//!
//! What this proves: `typeCheck` of CtxCall.runar.zig and RecCtx2.runar.zig
//! reports an error naming `ctx.bump`; the same contract calling
//! `self.bump()` and `ctx.addOutput(...)` draws no such error.
//! What it does NOT prove: the peers' extra "Undefined variable 'ctx'"
//! diagnostic (Zig does not emit it); the error's source location. The 7-tier
//! shape is conformance/negatives/f0637-stateful-context-method-call-parity.test.ts.

const std = @import("std");
const parse_zig = @import("../passes/parse_zig.zig");
const typecheck = @import("../passes/typecheck.zig");

const NEEDLE = "unknown function 'ctx.bump'";

const CTX_CALL =
    \\const runar = @import("runar");
    \\
    \\pub const CtxCall = struct {
    \\    pub const Contract = runar.StatefulSmartContract;
    \\
    \\    count: i64 = 0,
    \\
    \\    pub fn init(count: i64) CtxCall {
    \\        return .{ .count = count };
    \\    }
    \\
    \\    fn bump(self: *CtxCall) void {
    \\        self.count = self.count + 1;
    \\    }
    \\
    \\    pub fn go(self: *CtxCall, ctx: runar.StatefulContext, n: i64) void {
    \\        _ = n;
    \\        ctx.bump();
    \\        self.count = self.count + 1;
    \\    }
    \\};
    \\
;

const REC_CTX2 =
    \\const runar = @import("runar");
    \\
    \\pub const RecCtx2 = struct {
    \\    pub const Contract = runar.StatefulSmartContract;
    \\
    \\    count: i64 = 0,
    \\
    \\    pub fn init(count: i64) RecCtx2 {
    \\        return .{ .count = count };
    \\    }
    \\
    \\    fn bump(self: *RecCtx2, ctx: runar.StatefulContext) void {
    \\        ctx.bump();
    \\        self.count = self.count + 1;
    \\    }
    \\
    \\    pub fn go(self: *RecCtx2, ctx: runar.StatefulContext) void {
    \\        self.bump(ctx);
    \\    }
    \\};
    \\
;

const CONTROL =
    \\const runar = @import("runar");
    \\
    \\pub const CtxCall = struct {
    \\    pub const Contract = runar.StatefulSmartContract;
    \\
    \\    count: i64 = 0,
    \\
    \\    pub fn init(count: i64) CtxCall {
    \\        return .{ .count = count };
    \\    }
    \\
    \\    fn bump(self: *CtxCall) void {
    \\        self.count = self.count + 1;
    \\    }
    \\
    \\    pub fn go(self: *CtxCall, ctx: runar.StatefulContext, n: i64) void {
    \\        self.bump();
    \\        ctx.addOutput(n, .{self.count});
    \\    }
    \\};
    \\
;

fn ctxErrors(work: std.mem.Allocator, src: []const u8) !usize {
    const r = parse_zig.parseZig(work, src, "CtxCall.runar.zig");
    if (r.errors.len > 0) {
        for (r.errors) |e| std.debug.print("F-0637: parse error: {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
    const res = try typecheck.typeCheck(work, r.contract.?);
    var n: usize = 0;
    for (res.errors) |e| {
        if (std.mem.indexOf(u8, e, NEEDLE) != null) n += 1;
    }
    return n;
}

test "F-0637: CtxCall, ctx.bump() on a StatefulContext handle, is refused by typeCheck" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try ctxErrors(arena.allocator(), CTX_CALL));
}

test "F-0637: RecCtx2, ctx.bump() inside bump itself, is refused by typeCheck" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 1), try ctxErrors(arena.allocator(), REC_CTX2));
}

test "F-0637 control: self.bump() and ctx.addOutput(...) draw no such error" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectEqual(@as(usize, 0), try ctxErrors(arena.allocator(), CONTROL));
}
