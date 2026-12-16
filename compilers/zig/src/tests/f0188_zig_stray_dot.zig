//! F-0188 (CL-BUG-176): a stray `.` in a `.runar.zig` method is refused,
//! located at the `.`, instead of making the parser drop the code around it.
//!
//! The defect, three paths in `parse_zig.zig`:
//!   A `parsePrimary`'s `.dot` arm handles the one primary that starts with
//!     `.`, the list literal `.{ ... }`. For any other `.` it returned null
//!     WITHOUT a diagnostic, and `parseExpressionStatement` skipped one more
//!     token. `. runar.assert(runar.checkSig(sig, self.pk));` lost `. runar`
//!     and `. assert` and became the bare expression statement
//!     `(checkSig(sig, pk));`, whose result the final NIP dropped: the stale
//!     CLI compiled the audit probe to `7c00ac7c519c77`, enforcing only
//!     `a == 1` (spent with sig=OP_0 on bitcoin-sv).
//!   B1 `parsePostfix` reduced a receiver that is not a name to "unknown",
//!     replaced the expression, and took `<x>.runar.f(...)` as the `runar.`
//!     namespace, so `runar.assert(runar.checkSig(sig, self.pk)) . runar.assert(a > 0);`
//!     (a `.` typed for `;`) compiled as `runar.assert(a > 0)` alone
//!     (`7600a069519c77`).
//!   B2 `parseReturnStmt` skipped `return .{ ... }` to its `}` as a bare
//!     `return;`, so a void helper returning
//!     `.{ runar.assert(runar.checkSig(sig, self.pk)) }` lost the check
//!     (`519c77`). It and the init-body loop also dropped any other `.` after
//!     `return` (`return . x;` compiled as `return x;`).
//! The other six tiers refuse every one of these.
//!
//! What this proves: each shape is refused with its sentence located
//! `<file>:<line>:<column>` (1-based line, 0-based column) at the stray `.`:
//! `unexpected token: '.'` for A (statement start `.`, `..`, `. .`, `.*`;
//! `= .x`; `.x` as an argument), B1 (spaced and glued) and `return . x` (a
//! helper and `init`); `'return .{ ... }' is only supported as the struct
//! return of 'init'` for B2. The controls parse with no error: the probe
//! without the `.`, B1 with `;`, a `.{ ... }` / `&.{ ... }` list-literal
//! argument, `init`'s `return .{ .pk = pk };`, and chains `self.x` and
//! `runar.f(...)` that keep a name receiver.
//! What it does NOT prove: anything past the parser (see
//! conformance/negatives/f0188-zig-stray-dot-parity.test.ts for the seven
//! tiers end to end).

const std = @import("std");
const parse_zig = @import("../passes/parse_zig.zig");

const UNEXPECTED_DOT = "unexpected token: '.'";
const METHOD_STRUCT_RETURN = "'return .{ ... }' is only supported as the struct return of 'init'";

/// `unlock`'s first statement sits on line 13 at 0-based column 8; `init`'s
/// return on line 9; `helper` (if any) is spliced in at the start of line
/// 16, so a helper that opens with a newline puts its `fn` on line 17.
fn contract(work: std.mem.Allocator, first: []const u8, helper: []const u8, init_return: []const u8) ![]const u8 {
    return contractInit(work, "pub fn", first, helper, init_return);
}

/// `contract` with `init` declared as `<init_kw> init(...)`.
fn contractInit(work: std.mem.Allocator, init_kw: []const u8, first: []const u8, helper: []const u8, init_return: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\const runar = @import("runar");
        \\
        \\pub const T = struct {{
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pk: runar.PubKey,
        \\
        \\    {s} init(pk: runar.PubKey) T {{
        \\        {s}
        \\    }}
        \\
        \\    pub fn unlock(self: *const T, sig: runar.Sig, a: i64) void {{
        \\        {s}
        \\        runar.assert(a == 1);
        \\    }}
        \\{s}}};
        \\
    , .{ init_kw, init_return, first, helper });
}

const INIT_RETURN = "return .{ .pk = pk };";

fn expectRefusedSrc(work: std.mem.Allocator, src: []const u8, line: u32, col: u32, msg: []const u8) !void {
    const want = try std.fmt.allocPrint(work, "T.runar.zig:{d}:{d}: {s}", .{ line, col, msg });
    const r = parse_zig.parseZig(work, src, "T.runar.zig");
    for (r.errors) |e| {
        if (std.mem.eql(u8, e, want)) return;
    }
    std.debug.print("F-0188: not refused with `{s}`; got {d} errors\n{s}\n", .{ want, r.errors.len, src });
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.TestUnexpectedResult;
}

fn expectRefused(work: std.mem.Allocator, first: []const u8, col: u32) !void {
    try expectRefusedSrc(work, try contract(work, first, "", INIT_RETURN), 13, col, UNEXPECTED_DOT);
}

fn expectCleanSrc(work: std.mem.Allocator, src: []const u8) !void {
    const r = parse_zig.parseZig(work, src, "T.runar.zig");
    if (r.errors.len != 0 or r.contract == null) {
        std.debug.print("F-0188 control: {d} errors\n{s}\n", .{ r.errors.len, src });
        for (r.errors) |e| std.debug.print("  {s}\n", .{e});
        return error.TestUnexpectedResult;
    }
}

fn expectClean(work: std.mem.Allocator, first: []const u8) !void {
    try expectCleanSrc(work, try contract(work, first, "", INIT_RETURN));
}

test "F-0188 A: a stray '.' before a statement is refused at the '.'" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // Audit probe ZigDotTypo: the checkSig result used to be dropped.
    try expectRefused(work, ". runar.assert(runar.checkSig(sig, self.pk));", 8);
    try expectRefused(work, ".runar.assert(runar.checkSig(sig, self.pk));", 8);
    try expectRefused(work, ".. runar.assert(runar.checkSig(sig, self.pk));", 8);
    try expectRefused(work, ". . runar.assert(runar.checkSig(sig, self.pk));", 8);
    try expectRefused(work, ".* runar.assert(runar.checkSig(sig, self.pk));", 8);
}

test "F-0188 A: a '.' that does not begin '.{' is refused in other expression positions" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectRefused(work, "const ok = .x; runar.assert(ok);", 19);
    try expectRefused(work, "runar.assert(runar.checkSig(sig, .pk));", 41);
}

test "F-0188 B1: a '.' after a complete call is refused at the '.'" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // `runar.assert(runar.checkSig(sig, self.pk))` is 42 bytes.
    try expectRefused(work, "runar.assert(runar.checkSig(sig, self.pk)) . runar.assert(a > 0);", 51);
    try expectRefused(work, "runar.assert(runar.checkSig(sig, self.pk)).runar.assert(a > 0);", 50);
    // An index result is not a receiver either.
    try expectRefused(work, "const xs = .{ a, a }; runar.assert(xs[0].y == 1);", 48);
}

test "F-0188 B2 and return-dot: `return .{` outside init and `return . x` are refused at the '.'" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectRefusedSrc(work, try contract(work, "self.h(sig);",
        \\
        \\    fn h(self: *const T, sig: runar.Sig) void {
        \\        return .{ runar.assert(runar.checkSig(sig, self.pk)) };
        \\    }
        \\
    , INIT_RETURN), 18, 15, METHOD_STRUCT_RETURN);
    try expectRefusedSrc(work, try contract(work, "runar.assert(self.h(a));",
        \\
        \\    fn h(self: *const T, x: i64) bool {
        \\        _ = self;
        \\        return . x > 0;
        \\    }
        \\
    , INIT_RETURN), 19, 15, UNEXPECTED_DOT);
    try expectRefusedSrc(work, try contract(work, "runar.assert(runar.checkSig(sig, self.pk));", "", "return . pk;"), 9, 15, UNEXPECTED_DOT);
}

test "F-0188: controls still parse" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    try expectClean(work, "runar.assert(runar.checkSig(sig, self.pk));");
    try expectClean(work, "runar.assert(runar.checkSig(sig, self.pk)); runar.assert(a > 0);");
    try expectClean(work, "runar.assert(runar.checkMultiSig(.{sig}, .{self.pk}));");
    try expectClean(work, "runar.assert(runar.checkMultiSig(&.{sig}, &.{self.pk}));");
    try expectCleanSrc(work, try contract(work, "runar.assert(self.h(a));",
        \\
        \\    fn h(self: *const T, x: i64) bool {
        \\        _ = self;
        \\        return x > 0;
        \\    }
        \\
    , INIT_RETURN));
}

test "F-0188 round 3: a non-pub `fn init` keeps its top-level struct return" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    const first = "runar.assert(runar.checkSig(sig, self.pk));";
    // All seven tiers compile this (7c00ad519c). A non-`pub` `fn init` is
    // parsed by parseMethod, whose body reaches parseReturnStmt.
    try expectCleanSrc(work, try contractInit(work, "fn", first, "", INIT_RETURN));
    // Nested under `if`, in either spelling of `init`, it is refused, as the
    // six other tiers refuse it. `        if (true) { return ` puts the `.`
    // at column 27.
    const nested = "if (true) { return .{ .pk = pk }; }";
    try expectRefusedSrc(work, try contractInit(work, "fn", first, "", nested), 9, 27, METHOD_STRUCT_RETURN);
    try expectRefusedSrc(work, try contractInit(work, "pub fn", first, "", nested), 9, 27, METHOD_STRUCT_RETURN);
    // A helper is still refused (B2), with a non-pub `fn init` alongside.
    try expectRefusedSrc(work, try contractInit(work, "fn", "self.h(sig);",
        \\
        \\    fn h(self: *const T, sig: runar.Sig) void {
        \\        return .{ runar.assert(runar.checkSig(sig, self.pk)) };
        \\    }
        \\
    , INIT_RETURN), 18, 15, METHOD_STRUCT_RETURN);
}

/// A contract with no `pub fn init`: `members` starts on line 8, so a
/// non-`pub` `fn init` written first has its body on line 9.
fn contractMembers(work: std.mem.Allocator, members: []const u8, first: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\const runar = @import("runar");
        \\
        \\pub const T = struct {{
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pk: runar.PubKey,
        \\
        \\{s}
        \\    pub fn unlock(self: *const T, sig: runar.Sig, a: i64) void {{
        \\        {s}
        \\        runar.assert(a == 1);
        \\    }}
        \\}};
        \\
    , .{ members, first });
}

const STRUCT_INIT_DOT = "expected '.' before struct-init field name";

/// A non-`pub` `fn init` whose body is `return <literal>;` on line 9.
fn initMethod(work: std.mem.Allocator, literal: []const u8) ![]const u8 {
    return std.fmt.allocPrint(work,
        \\    fn init(self: *const T, sig: runar.Sig) void {{
        \\        return {s};
        \\    }}
    , .{literal});
}

test "F-0188 round 4: a non-pub `fn init` struct return is a field list whose values evaluate nothing" {
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const work = arena.allocator();
    // R2: called as a method, the checkSig used to be skipped (519c77). The
    // six other tiers refuse the non-field entry.
    try expectRefusedSrc(work, try contractMembers(work, try initMethod(work, ".{ runar.assert(runar.checkSig(sig, self.pk)) }"), "self.init(sig);"), 9, 18, STRUCT_INIT_DOT);
    // R2': the same, beside a normal `pub fn init` (`fn init` is spliced in
    // as the helper: its return sits on line 18).
    try expectRefusedSrc(work, try contractInit(work, "pub fn", "self.init(sig);",
        \\
        \\    fn init(self: *const T, sig: runar.Sig) void {
        \\        return .{ runar.assert(runar.checkSig(sig, self.pk)) };
        \\    }
        \\
    , INIT_RETURN), 18, 18, STRUCT_INIT_DOT);
    // A mixed literal: the non-field entry (after `.pk = self.pk, `).
    try expectRefusedSrc(work, try contractMembers(work, try initMethod(work, ".{ .pk = self.pk, runar.assert(runar.checkSig(sig, self.pk)) }"), "self.init(sig);"), 9, 33, STRUCT_INIT_DOT);
    // A field value that evaluates something would be discarded unseen.
    try expectRefusedSrc(work, try contractMembers(work, try initMethod(work, ".{ .pk = runar.assert(runar.checkSig(sig, self.pk)) }"), "self.init(sig);"), 9, 15, "field 'pk' of the struct return of a non-pub 'init' must be a name or a literal");
    // Control: names, property reads and literals parse (R1 is the
    // `.pk = pk` control in the round-3 test).
    try expectCleanSrc(work, try contractMembers(work, try initMethod(work, ".{ .pk = self.pk }"), "self.init(sig);"));
}
