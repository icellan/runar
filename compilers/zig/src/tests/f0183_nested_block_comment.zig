//! F-0183 (CL-BUG-142): .runar.rs and .runar.move block comments nest, as
//! in rustc and the Move compiler.
//!
//! Pre-fix, both lexers ended a block comment at the first `*/`. A method
//! commented out around an inner comment (`/* x /* y */ <method> */`) was
//! lexed as live code and became a public spending entry point; with an
//! `assert!(true)` body it compiled to an always-true dispatch arm in every
//! tier. An unclosed `/*` was accepted silently.
//!
//! What this proves: the commented-out `debug` method is not in the parsed
//! method list on either surface (only `unlock` is), with no errors; boundary
//! shapes (`/*/`, `/**/`, a `/*` inside a line comment) lex as rustc does; an
//! unclosed comment is refused with "unterminated block comment" at the line
//! and 0-based column of the outermost `/*`.
//! What it does not prove: the emitted bytes and the other six tiers
//! (conformance/negatives/f0183-nested-block-comment-parity.test.ts pins
//! those against the control contract, fold ON and OFF).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

const RS = "RsNest2.runar.rs";
const MV = "MvNest.runar.move";

const RS_HEAD =
    "use runar::prelude::*;\n" ++
    "#[runar::contract]\n" ++
    "pub struct RsNest2 {\n" ++
    "    #[readonly]\n" ++
    "    pub pk: PubKey,\n" ++
    "}\n" ++
    "impl RsNest2 {\n" ++
    "    pub fn unlock(&self, sig: &Sig) {\n" ++
    "        assert!(check_sig(sig, self.pk));\n" ++
    "    }\n" ++
    "}\n";

const RS_DEBUG =
    "impl RsNest2 {\n" ++
    "    pub fn debug(&self) {\n" ++
    "        assert!(true);\n" ++
    "    }\n" ++
    "}\n";

const MV_HEAD =
    "module MvNest {\n" ++
    "    use runar::types::{PubKey, Sig};\n" ++
    "    use runar::crypto::{check_sig};\n" ++
    "\n" ++
    "    struct MvNest {\n" ++
    "        pk: PubKey,\n" ++
    "    }\n" ++
    "\n" ++
    "    public fun unlock(contract: &MvNest, sig: Sig) {\n" ++
    "        assert!(check_sig(sig, contract.pk), 0);\n" ++
    "    }\n";

const MV_DEBUG =
    "    public fun debug(contract: &MvNest) {\n" ++
    "        assert!(true, 0);\n" ++
    "    }\n";

const MV_CONTROL = MV_HEAD ++ "}\n";

const MSG = "unterminated block comment";

fn expectMethods(src: []const u8, file: []const u8, want: []const []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src, file);
    for (r.errors) |e| std.debug.print("unexpected error: {s}\n", .{e});
    try std.testing.expectEqual(@as(usize, 0), r.errors.len);
    const c = r.contract orelse return error.NoContract;
    try std.testing.expectEqual(want.len, c.methods.len);
    for (want, 0..) |w, i| try std.testing.expectEqualStrings(w, c.methods[i].name);
}

fn expectRefused(src: []const u8, file: []const u8, want: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const r = compiler_api.parseSource(arena_state.allocator(), src, file);
    for (r.errors) |e| if (std.mem.eql(u8, e, want)) return;
    std.debug.print("want \"{s}\"; got:\n", .{want});
    for (r.errors) |e| std.debug.print("  {s}\n", .{e});
    return error.MissingDiagnostic;
}

const ONLY_UNLOCK = [_][]const u8{"unlock"};

test "F-0183 a nested block comment hides the commented-out method" {
    try expectMethods(RS_HEAD ++ "/* disabled /* nested */\n" ++ RS_DEBUG ++ "// */\n", RS, &ONLY_UNLOCK);
    try expectMethods(RS_HEAD ++ "/* a /* b /* c */ d */\n" ++ RS_DEBUG ++ "*/\n", RS, &ONLY_UNLOCK);
    try expectMethods(RS_HEAD ++ "/** doc /* inner */\n" ++ RS_DEBUG ++ "*/\n", RS, &ONLY_UNLOCK);
    try expectMethods(RS_HEAD ++ "/* /*/ */\n" ++ RS_DEBUG ++ "*/\n", RS, &ONLY_UNLOCK);
    try expectMethods("/**/" ++ RS_HEAD ++ "/***/\n", RS, &ONLY_UNLOCK);
    try expectMethods(RS_HEAD ++ "/* // */\n", RS, &ONLY_UNLOCK);
    try expectMethods(MV_HEAD ++ "    /* disabled /* nested */\n" ++ MV_DEBUG ++ "    // */\n}\n", MV, &ONLY_UNLOCK);
    try expectMethods(MV_HEAD ++ "    /* /*/ */\n" ++ MV_DEBUG ++ "    */\n}\n", MV, &ONLY_UNLOCK);
}

test "F-0183 a /* inside a line comment opens nothing" {
    const both = [_][]const u8{ "unlock", "debug" };
    try expectMethods(RS_HEAD ++ "// /* not an opener\n" ++ RS_DEBUG, RS, &both);
}

test "F-0183 an unclosed block comment is refused at its outermost opener" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try expectRefused(RS_HEAD ++ "/* tail", RS, RS ++ ":12:0: " ++ MSG);
    try expectRefused(RS_HEAD ++ "/* a /* b */\n", RS, RS ++ ":12:0: " ++ MSG);
    try expectRefused(RS_HEAD ++ "/*", RS, RS ++ ":12:0: " ++ MSG);
    const rs_body = try std.mem.replaceOwned(u8, a, RS_HEAD, "assert!(check_sig", "/* assert!(check_sig");
    try expectRefused(rs_body, RS, RS ++ ":9:8: " ++ MSG);
    try expectRefused(MV_CONTROL ++ "/* tail", MV, MV ++ ":13:0: " ++ MSG);
    try expectRefused(MV_CONTROL ++ "/* a /* b */\n", MV, MV ++ ":13:0: " ++ MSG);
    const mv_body = try std.mem.replaceOwned(u8, a, MV_CONTROL, "assert!(check_sig", "/* assert!(check_sig");
    try expectRefused(mv_body, MV, MV ++ ":10:8: " ++ MSG);
}
