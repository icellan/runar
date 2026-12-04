//! F-0129 — an affine Sig consumed through an array literal, a ByteString
//! upcast alias, `toByteString(..)` or a ternary is still consumed; and a
//! non-array-literal `checkMultiSig` argument is type-checked.
//!
//! The checker only tracked a consuming argument that WAS an affine-typed
//! identifier or `this.x`, so `checkMultiSig([sig, sig], ..)`,
//! `const b: ByteString = sig; checkSig(b, ..); checkSig(b, ..)`,
//! `checkSig(toByteString(sig), ..); checkSig(sig, ..)` and
//! `checkSig(c ? sig : sig, ..); checkSig(sig, ..)` all compiled. Zig also
//! skipped typechecking a non-array-literal `checkMultiSig` argument, so
//! `checkMultiSig(sig, this.pk)` failed only in stack lowering.
//!
//! Proves: the type checker's verdict on each shape, and -- because the
//! checker runs on `std.testing.allocator` -- that the alias lists it now owns
//! are released on every path: a ternary-bound alias, a redeclared alias name
//! (frees the previous list), a shadowing local with no origins (removes and
//! frees), and the snapshot/restore around if/else arms and loop bodies that
//! makes aliases follow lexical scope. Does not prove: anything about the
//! emitted script; the seven-tier CLI matrix is
//! conformance/runner/__tests__/f0129-affine-lineage.test.ts.

const std = @import("std");
const parse_ts = @import("../passes/parse_ts.zig");
const typecheck = @import("../passes/typecheck.zig");

const Case = struct { body: []const u8, want: ?[]const u8 };

const cases = [_]Case{
    .{ .body = "assert(checkMultiSig([sig, sig], [this.pk, this.pk2]));", .want = "affine value 'sig' has already been consumed" },
    .{ .body = "assert(checkMultiSig([sig], [this.pk])); assert(checkSig(sig, this.pk2));", .want = "affine value 'sig' has already been consumed" },
    .{ .body = "const sigs = [sig, sig]; assert(checkMultiSig(sigs, [this.pk, this.pk2]));", .want = "affine value 'sigs' has already been consumed" },
    .{ .body = "const b: ByteString = sig; assert(checkSig(b, this.pk)); assert(checkSig(b, this.pk2));", .want = "affine value 'b' has already been consumed" },
    .{ .body = "assert(checkSig(toByteString(sig), this.pk)); assert(checkSig(sig, this.pk2));", .want = "affine value 'sig' has already been consumed" },
    .{ .body = "assert(checkSig(flag ? sig : sig, this.pk)); assert(checkSig(sig, this.pk2));", .want = "affine value 'sig' has already been consumed" },
    .{ .body = "const s: Sig = flag ? sig : sig2; assert(checkSig(s, this.pk)); assert(checkSig(sig2, this.pk2));", .want = "affine value 'sig2' has already been consumed" },
    .{ .body = "assert(checkMultiSig(sig, this.pk));", .want = "argument 1 of checkMultiSig(): expected 'Sig[]', got 'Sig'" },
    // Accepted: distinct Sigs, one consumption per arm, a ternary of one Sig
    // consumed once, an alias that is only read, a redeclared alias name.
    .{ .body = "assert(checkMultiSig([sig, sig2], [this.pk, this.pk2]));", .want = null },
    .{ .body = "const sigs = [sig, sig2]; assert(checkMultiSig(sigs, [this.pk, this.pk2]));", .want = null },
    .{ .body = "if (flag) { assert(checkMultiSig([sig], [this.pk])); } else { assert(checkSig(sig, this.pk2)); }", .want = null },
    .{ .body = "assert(checkSig(flag ? sig : sig, this.pk));", .want = null },
    .{ .body = "const b: ByteString = sig; assert(len(b) > 0n); assert(checkSig(sig, this.pk));", .want = null },
    .{ .body = "if (flag) { const t: Sig = flag ? sig : sig2; assert(checkSig(t, this.pk)); } else { const t: Sig = flag ? sig2 : sig; assert(checkSig(t, this.pk2)); }", .want = null },
    .{ .body = "const b: Sig = sig; const t: Sig = flag ? b : sig2; assert(len(t) > 0n); assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2));", .want = null },
    .{ .body = "if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } else { const b: ByteString = other; assert(checkSig(b, this.pk)); } assert(checkSig(sig, this.pk2));", .want = null },
    .{ .body = "if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } const b: ByteString = other; assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));", .want = null },
    .{ .body = "const b: ByteString = sig; if (flag) { const b: ByteString = other; assert(len(b) > 0n); } assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));", .want = "affine value 'sig' has already been consumed" },
    .{ .body = "const b: ByteString = sig; if (flag) { const b: ByteString = sig2; assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2)); } assert(len(b) > 0n);", .want = "affine value 'sig2' has already been consumed" },
    .{ .body = "assert(checkSig(flag ? sig : sig2, this.pk)); assert(checkSig(flag ? sig2 : sig, this.pk2));", .want = "has already been consumed" },
    // Loop-body scope: an alias declared in the body ends with the loop (the
    // restore frees the body's copy), and a `let` without an initializer
    // shadows an outer alias only inside its block.
    .{ .body = "for (let i = 0n; i < 1n; i++) { const b: ByteString = sig; assert(len(b) > 0n); } const b: ByteString = other; assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));", .want = null },
    .{ .body = "const b: ByteString = sig; for (let i = 0n; i < 1n; i++) { const b: ByteString = other; assert(len(b) > 0n); } assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));", .want = "affine value 'sig' has already been consumed" },
};

test "F-0129: affine lineage through arrays, upcasts, toByteString and ternaries" {
    for (cases) |c| {
        var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
        defer arena.deinit();
        const w = arena.allocator();
        const src = try std.fmt.allocPrint(w,
            \\class C extends SmartContract {{
            \\  readonly pk: PubKey;
            \\  readonly pk2: PubKey;
            \\  constructor(pk: PubKey, pk2: PubKey) {{ super(pk, pk2); this.pk = pk; this.pk2 = pk2; }}
            \\  public m(sig: Sig, sig2: Sig, flag: boolean, other: ByteString) {{
            \\    {s}
            \\    assert(true);
            \\  }}
            \\}}
        , .{c.body});
        const parsed = parse_ts.parseTs(w, src, "F0129.runar.ts");
        if (parsed.errors.len > 0) {
            for (parsed.errors) |e| std.debug.print("  unexpected parse error: {s}\n", .{e});
            return error.TestFixtureDidNotParse;
        }
        // The checker runs on the leak-checking allocator (see header).
        const result = try typecheck.typeCheck(std.testing.allocator, parsed.contract orelse return error.TestFixtureDidNotParse);
        defer result.deinit(std.testing.allocator);
        if (c.want) |needle| {
            var found = false;
            for (result.errors) |msg| {
                if (std.mem.indexOf(u8, msg, needle) != null) found = true;
            }
            if (!found) {
                for (result.errors) |msg| std.debug.print("    got: {s}\n", .{msg});
                std.debug.print("  F-0129 not refused: {s}\n", .{c.body});
                return error.AffineLineageBypassAccepted;
            }
        } else if (result.errors.len != 0) {
            for (result.errors) |msg| std.debug.print("  F-0129 unexpected error in {s}: {s}\n", .{ c.body, msg });
            return error.ValidShapeRefused;
        }
    }
}
