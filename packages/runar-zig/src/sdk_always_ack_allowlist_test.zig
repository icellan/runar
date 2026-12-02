//! Testing-gap remediation Phase A5 (Zig tier): machine-checked gate on the
//! always-ack `MockProvider` escape hatches (`MockProvider.initAlwaysAck`,
//! `disableBroadcastValidation`, `enableBroadcastValidation(false)`).
//!
//! A source file may only use one of those escape hatches if it has a matching
//! entry in `always_ack_allowlist.json`. Enforced in BOTH directions: it fails
//! on unlisted always-ack usage (someone quietly re-disabling the fund-safety
//! net) AND on stale entries (a file that no longer needs always-ack, or that
//! was deleted) — so the list can only shrink.
//!
//! Mirrors packages/runar-sdk/src/__tests__/always-ack-allowlist.test.ts,
//! packages/runar-go/always_ack_allowlist_test.go,
//! packages/runar-rs/tests/always_ack_allowlist.rs,
//! packages/runar-py/tests/test_always_ack_allowlist.py and
//! packages/runar-rb/spec/sdk/always_ack_allowlist_spec.rb.
//!
//! Known gaps (F-0082). The scan uses `std.zig.Tokenizer`, so it cannot lose
//! sync. Helper tracking covers ONLY named functions (`fn name`) called by
//! name, in the same file, as `alias.name` through `const alias = @import(..)`,
//! or as `@import(..).name`. These are NOT tracked, so a file that opts out
//! through them is not flagged:
//!   - struct-namespaced helpers (`ack.H.make(a)`), and `pub var` / `pub const`
//!     provider instances or function values declared in another file;
//!   - re-exports through another file (`r.helpers.make(a)` where `r` has
//!     `pub const helpers = @import(..)`), and an alias of an import alias;
//!   - `inline for (std.meta.fields(MockProvider))` writes that never name the
//!     field;
//!   - names built at comptime (`"validate_" ++ "broadcasts"`) and hand-rolled
//!     providers that ack everything;
//!   - an escaped string literal naming a field or method, e.g.
//!     `@field(p, "validate\x5fbroadcasts") = false` (the backslash rule
//!     covers quoted identifiers only, not string literals).

const std = @import("std");

const SELF = "src/sdk_always_ack_allowlist_test.zig";
/// The definition site. `sdk_provider.zig` declares the escape hatches; it is
/// not a test file and is never itself allowlisted.
const PROVIDER = "src/sdk_provider.zig";

const VALID_CATEGORIES = [_][]const u8{
    "structure-only", "negative-api", "fixture-shape", "pending-a3",
};

/// Call-site patterns.
const PATTERNS = [_][]const u8{
    "MockProvider.initAlwaysAck(",
    ".disableBroadcastValidation()",
    ".enableBroadcastValidation(false)",
};

fn packageRoot(allocator: std.mem.Allocator) ![]u8 {
    const z = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, ".", allocator);
    defer allocator.free(z);
    return try allocator.dupe(u8, z);
}

fn readAllowlist(allocator: std.mem.Allocator, root: []const u8) !std.json.Parsed(std.json.Value) {
    const path = try std.fs.path.join(allocator, &.{ root, "always_ack_allowlist.json" });
    defer allocator.free(path);
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(1024 * 1024));
    defer allocator.free(raw);
    return std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
}

/// F-0082: the substring scan above missed direct field writes, aliases,
/// `@field` by name, nested directories, and helpers defined in one file and
/// called from another. The token checks below catch those; `PATTERNS` stays
/// so the scan is a superset of what it was.
const HATCH_IDENTS = [_][]const u8{ "initAlwaysAck", "disableBroadcastValidation" };
const FLAG_IDENT = "validate_broadcasts";
const ENABLE_IDENT = "enableBroadcastValidation";
const DYNAMIC_NAMES = HATCH_IDENTS ++ [_][]const u8{ FLAG_IDENT, ENABLE_IDENT };

/// MAX_ALLOWLIST_ENTRIES ratchet, as in the TS tier: lower it when an entry is
/// removed, never raise it to admit a new one.
const MAX_ALLOWLIST_ENTRIES = 1;

const Tok = std.zig.Token;

const Func = struct { name: []const u8, lo: usize, hi: usize };
const Import = struct { alias: []const u8, target: []const u8 };

const ScannedFile = struct {
    rel: []const u8,
    src: [:0]const u8,
    toks: []const Tok,
    funcs: []const Func,
    imports: []const Import,
    ack: std.StringHashMapUnmanaged(void) = .empty,
};

fn tokText(f: *const ScannedFile, i: usize) []const u8 {
    const t = f.toks[i];
    const text = f.src[t.loc.start..t.loc.end];
    // `@"validate_broadcasts"` names the same thing as `validate_broadcasts`.
    if (t.tag == .identifier and text.len >= 3 and text[0] == '@' and text[1] == '"' and text[text.len - 1] == '"')
        return text[2 .. text.len - 1];
    return text;
}

/// True when token i ends an expression, so a literal before it stands alone.
fn endsExpr(f: *const ScannedFile, i: usize) bool {
    return isTag(f, i, .comma) or isTag(f, i, .semicolon) or isTag(f, i, .r_brace) or isTag(f, i, .r_paren);
}

fn isIdent(f: *const ScannedFile, i: usize, name: []const u8) bool {
    return i < f.toks.len and f.toks[i].tag == .identifier and std.mem.eql(u8, tokText(f, i), name);
}

/// True when token i is the literal `true`. Compares the RAW source text:
/// `@"true"` is a legal user identifier distinct from the primitive `true`, so
/// the `@"name"` normalisation in `tokText` must not apply here (F-0082 r3).
fn isLiteralTrue(f: *const ScannedFile, i: usize) bool {
    if (i >= f.toks.len or f.toks[i].tag != .identifier) return false;
    const t = f.toks[i];
    return std.mem.eql(u8, f.src[t.loc.start..t.loc.end], "true");
}

fn isTag(f: *const ScannedFile, i: usize, tag: Tok.Tag) bool {
    return i < f.toks.len and f.toks[i].tag == tag;
}

fn inList(comptime list: anytype, s: []const u8) bool {
    for (list) |x| {
        if (std.mem.eql(u8, x, s)) return true;
    }
    return false;
}

/// True when tokens [lo, hi) opt out of broadcast validation by themselves.
fn directHit(f: *const ScannedFile, lo: usize, hi: usize) bool {
    var i = lo;
    while (i < hi) : (i += 1) {
        const t = f.toks[i];
        const text = tokText(f, i);
        switch (t.tag) {
            .identifier => {
                if (inList(HATCH_IDENTS, text)) return true;
                // `@"validate\x5fbroadcasts"`: an escaped quoted identifier
                // can spell any name; it is not decoded, so it is flagged
                if (std.mem.indexOfScalar(u8, f.src[t.loc.start..t.loc.end], '\\') != null) return true;
                // `validate_broadcasts` anywhere except `= true` ending the expression
                if (std.mem.eql(u8, text, FLAG_IDENT) and
                    !(isTag(f, i + 1, .equal) and isLiteralTrue(f, i + 2) and endsExpr(f, i + 3))) return true;
                // `enableBroadcastValidation` anywhere except `(true)`
                if (std.mem.eql(u8, text, ENABLE_IDENT) and
                    !(isTag(f, i + 1, .l_paren) and isLiteralTrue(f, i + 2) and isTag(f, i + 3, .r_paren))) return true;
            },
            // `@field(p, "validate_broadcasts")` and the like
            .string_literal => if (text.len >= 2 and inList(DYNAMIC_NAMES, text[1 .. text.len - 1])) return true,
            else => {},
        }
    }
    return false;
}

fn scanFile(a: std.mem.Allocator, rel: []const u8, src: [:0]const u8) !ScannedFile {
    var toks: std.ArrayListUnmanaged(Tok) = .empty;
    var tz = std.zig.Tokenizer.init(src);
    while (true) {
        const t = tz.next();
        if (t.tag == .eof) break;
        try toks.append(a, t);
    }
    var f: ScannedFile = .{ .rel = rel, .src = src, .toks = toks.items, .funcs = &.{}, .imports = &.{} };

    const dir = std.fs.path.dirnamePosix(rel) orelse ".";
    var funcs: std.ArrayListUnmanaged(Func) = .empty;
    var imports: std.ArrayListUnmanaged(Import) = .empty;
    var i: usize = 0;
    while (i < f.toks.len) : (i += 1) {
        // const X = @import("path");
        if (isTag(&f, i, .keyword_const) and isTag(&f, i + 1, .identifier) and isTag(&f, i + 2, .equal) and
            isTag(&f, i + 3, .builtin) and std.mem.eql(u8, tokText(&f, i + 3), "@import") and
            isTag(&f, i + 4, .l_paren) and isTag(&f, i + 5, .string_literal))
        {
            const lit = tokText(&f, i + 5);
            try imports.append(a, .{
                .alias = tokText(&f, i + 1),
                .target = try std.fs.path.resolvePosix(a, &.{ dir, lit[1 .. lit.len - 1] }),
            });
        }
        // fn name(...) ... { body }
        if (isTag(&f, i, .keyword_fn) and isTag(&f, i + 1, .identifier)) {
            var j = i + 2;
            while (j < f.toks.len and f.toks[j].tag != .l_brace and f.toks[j].tag != .semicolon) : (j += 1) {}
            if (!isTag(&f, j, .l_brace)) continue;
            var depth: usize = 0;
            var k = j;
            while (k < f.toks.len) : (k += 1) {
                switch (f.toks[k].tag) {
                    .l_brace => depth += 1,
                    .r_brace => {
                        depth -= 1;
                        if (depth == 0) break;
                    },
                    else => {},
                }
            }
            try funcs.append(a, .{ .name = tokText(&f, i + 1), .lo = j, .hi = @min(k + 1, f.toks.len) });
        }
    }
    f.funcs = funcs.items;
    f.imports = imports.items;
    return f;
}

fn findFile(files: []ScannedFile, rel: []const u8) ?*ScannedFile {
    for (files) |*f| {
        if (std.mem.eql(u8, f.rel, rel)) return f;
    }
    return null;
}

/// True when tokens [lo, hi) call an always-ack helper: one in this file, one
/// reached as `alias.name` through `const alias = @import(..)`, or one reached
/// as `@import(..).name`.
fn usesAckHelper(files: []ScannedFile, f: *const ScannedFile, lo: usize, hi: usize) !bool {
    const dir = std.fs.path.dirnamePosix(f.rel) orelse ".";
    var i = lo;
    while (i < hi) : (i += 1) {
        if (f.toks[i].tag == .identifier and isTag(f, i + 1, .l_paren) and !isTag(f, i -| 1, .period) and
            !isTag(f, i -| 1, .keyword_fn) and f.ack.contains(tokText(f, i))) return true;
        if (f.toks[i].tag == .identifier and isTag(f, i + 1, .period) and isTag(f, i + 2, .identifier)) {
            for (f.imports) |imp| {
                if (!std.mem.eql(u8, imp.alias, tokText(f, i))) continue;
                const target = findFile(files, imp.target) orelse continue;
                if (target.ack.contains(tokText(f, i + 2))) return true;
            }
        }
        if (f.toks[i].tag == .builtin and std.mem.eql(u8, tokText(f, i), "@import") and
            isTag(f, i + 2, .string_literal) and isTag(f, i + 3, .r_paren) and
            isTag(f, i + 4, .period) and isTag(f, i + 5, .identifier))
        {
            const lit = tokText(f, i + 2);
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            var fba = std.heap.FixedBufferAllocator.init(&buf);
            const rel = try std.fs.path.resolvePosix(fba.allocator(), &.{ dir, lit[1 .. lit.len - 1] });
            const target = findFile(files, rel) orelse continue;
            if (target.ack.contains(tokText(f, i + 5))) return true;
        }
    }
    return false;
}

/// Package-relative paths of every `src/**.zig` that opts out of broadcast
/// validation, directly or through a helper defined in another file.
fn filesUsingAlwaysAck(allocator: std.mem.Allocator, root: []const u8) ![][]u8 {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const io = std.testing.io;

    const src_path = try std.fs.path.join(a, &.{ root, "src" });
    const dir = try std.Io.Dir.cwd().openDir(io, src_path, .{ .iterate = true });
    defer dir.close(io);

    var files: std.ArrayListUnmanaged(ScannedFile) = .empty;
    var hit: std.StringHashMapUnmanaged(void) = .empty;
    var walker = try dir.walk(a);
    defer walker.deinit();
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (!std.mem.endsWith(u8, entry.basename, ".zig")) continue;
        const rel = try std.fmt.allocPrint(a, "src/{s}", .{entry.path});
        std.mem.replaceScalar(u8, rel, '\\', '/');
        if (std.mem.eql(u8, rel, SELF) or std.mem.eql(u8, rel, PROVIDER)) continue;

        const abs = try std.fs.path.join(a, &.{ root, rel });
        const body = std.Io.Dir.cwd().readFileAlloc(io, abs, a, .limited(32 * 1024 * 1024)) catch continue;
        for (PATTERNS) |pat| {
            if (std.mem.indexOf(u8, body, pat) != null) try hit.put(a, rel, {});
        }
        const f = try scanFile(a, rel, try a.dupeZ(u8, body));
        if (directHit(&f, 0, f.toks.len)) try hit.put(a, rel, {});
        try files.append(a, f);
    }

    for (files.items) |*f| {
        for (f.funcs) |fun| {
            if (directHit(f, fun.lo, fun.hi)) try f.ack.put(a, fun.name, {});
        }
    }
    var changed = true;
    while (changed) {
        changed = false;
        for (files.items) |*f| {
            for (f.funcs) |fun| {
                if (f.ack.contains(fun.name)) continue;
                if (try usesAckHelper(files.items, f, fun.lo, fun.hi)) {
                    try f.ack.put(a, fun.name, {});
                    changed = true;
                }
            }
            if (!hit.contains(f.rel) and try usesAckHelper(files.items, f, 0, f.toks.len)) {
                try hit.put(a, f.rel, {});
                changed = true;
            }
        }
    }

    var found: std.ArrayListUnmanaged([]u8) = .empty;
    errdefer {
        for (found.items) |x| allocator.free(x);
        found.deinit(allocator);
    }
    var it = hit.keyIterator();
    while (it.next()) |k| try found.append(allocator, try allocator.dupe(u8, k.*));
    return found.toOwnedSlice(allocator);
}

fn freeList(allocator: std.mem.Allocator, list: [][]u8) void {
    for (list) |f| allocator.free(f);
    allocator.free(list);
}

test "always-ack allowlist: every entry is well formed and names an existing file" {
    const allocator = std.testing.allocator;
    const root = try packageRoot(allocator);
    defer allocator.free(root);

    var parsed = try readAllowlist(allocator, root);
    defer parsed.deinit();

    const entries = parsed.value.object.get("entries").?.array;
    for (entries.items) |e| {
        const file = e.object.get("file").?.string;
        const reason = e.object.get("reason").?.string;
        const category = e.object.get("category").?.string;
        try std.testing.expect(file.len > 0);
        try std.testing.expect(reason.len > 0);

        var category_ok = false;
        for (VALID_CATEGORIES) |c| {
            if (std.mem.eql(u8, c, category)) category_ok = true;
        }
        try std.testing.expect(category_ok);

        const abs = try std.fs.path.join(allocator, &.{ root, file });
        defer allocator.free(abs);
        std.Io.Dir.cwd().access(std.testing.io, abs, .{}) catch {
            std.debug.print(
                "always_ack_allowlist.json names '{s}', which does not exist; remove the entry\n",
                .{file},
            );
            return error.AllowlistEntryMissingFile;
        };
    }
}

test "always-ack allowlist: stays under the MAX_ALLOWLIST_ENTRIES ratchet ceiling" {
    const allocator = std.testing.allocator;
    const root = try packageRoot(allocator);
    defer allocator.free(root);

    var parsed = try readAllowlist(allocator, root);
    defer parsed.deinit();
    const n = parsed.value.object.get("entries").?.array.items.len;
    if (n > MAX_ALLOWLIST_ENTRIES) {
        std.debug.print(
            "always_ack_allowlist.json grew to {d} entries, above the ceiling of {d}. Lower the " ++
                "ceiling only when removing an entry; never raise it to admit a new one.\n",
            .{ n, MAX_ALLOWLIST_ENTRIES },
        );
        return error.AllowlistAboveCeiling;
    }
}

test "always-ack allowlist: no stale entries and no ungoverned opt-out" {
    const allocator = std.testing.allocator;
    const root = try packageRoot(allocator);
    defer allocator.free(root);

    var parsed = try readAllowlist(allocator, root);
    defer parsed.deinit();
    const entries = parsed.value.object.get("entries").?.array;

    const usage = try filesUsingAlwaysAck(allocator, root);
    defer freeList(allocator, usage);

    // Stale: an entry whose file no longer uses an escape hatch.
    for (entries.items) |e| {
        const file = e.object.get("file").?.string;
        var still_uses = false;
        for (usage) |u| {
            if (std.mem.eql(u8, u, file)) still_uses = true;
        }
        if (!still_uses) {
            std.debug.print(
                "STALE always_ack_allowlist.json entry '{s}' — the file no longer uses " ++
                    "MockProvider.initAlwaysAck / disableBroadcastValidation / " ++
                    "enableBroadcastValidation(false). Remove it: the allowlist must only shrink.\n",
                .{file},
            );
            return error.StaleAllowlistEntry;
        }
    }

    // Ungoverned: a file that uses an escape hatch without an entry.
    for (usage) |u| {
        var listed = false;
        for (entries.items) |e| {
            if (std.mem.eql(u8, e.object.get("file").?.string, u)) listed = true;
        }
        if (!listed) {
            std.debug.print(
                "Unlisted always-ack MockProvider usage in '{s}'. Add an entry to " ++
                    "always_ack_allowlist.json with a file, reason and category " ++
                    "(structure-only | negative-api | fixture-shape | pending-a3), or fix the " ++
                    "test to run under the default validating provider instead.\n",
                .{u},
            );
            return error.UngovernedAlwaysAckUsage;
        }
    }
}

// F-0082: the scan used to be a substring match over the top level of `src/`
// only. Each fixture below opts out of broadcast validation without matching
// it. They are written to a temp dir, never into `src/`, so they cannot trip
// the real gate. The fixtures are only tokenized, never compiled.
const Fixture = struct { path: []const u8, body: []const u8 };

const BYPASS_FIXTURES = [_]Fixture{
    // direct field write (AG-BUG-064): `validate_broadcasts` is a public field
    .{ .path = "src/field_write_test.zig", .body = "test { var p = MockProvider.init(a, \"t\"); p.validate_broadcasts = false; }\n" },
    .{ .path = "src/struct_literal_test.zig", .body = "test { const p: MockProvider = .{ .network = \"t\", .validate_broadcasts = false }; _ = p; }\n" },
    .{ .path = "src/field_builtin_test.zig", .body = "test { var p = MockProvider.init(a, \"t\"); @field(p, \"validate_broadcasts\") = false; }\n" },
    // aliasing the constructor / method, and whitespace
    .{ .path = "src/alias_ctor_test.zig", .body = "const make = MockProvider.initAlwaysAck;\ntest { var p = make(a, \"t\"); _ = &p; }\n" },
    .{ .path = "src/alias_type_test.zig", .body = "const M = provider_mod.MockProvider;\ntest { var p = M.initAlwaysAck (a, \"t\"); _ = &p; }\n" },
    .{ .path = "src/alias_disable_test.zig", .body = "const off = MockProvider.disableBroadcastValidation;\ntest { off(&p); }\n" },
    // enableBroadcastValidation with anything but a literal true
    .{ .path = "src/enable_var_test.zig", .body = "test { const on = false; p.enableBroadcastValidation(on); }\n" },
    // a subdirectory (AG-BUG-064: the scan was not recursive)
    .{ .path = "src/sub/nested_test.zig", .body = "test { p.validate_broadcasts = false; }\n" },
    // a helper defined in one file and called from another
    // (CL-GAP-263's setupContractAndDeploy shape) ...
    .{ .path = "src/helpers/ack.zig", .body = "pub const ANSWER = 42;\npub fn makeProvider(a: Allocator) MockProvider {\n    var p = MockProvider.init(a, \"t\");\n    p.validate_broadcasts = false;\n    return p;\n}\n" },
    .{ .path = "src/uses_helper_test.zig", .body = "const ack = @import(\"helpers/ack.zig\");\ntest { var p = ack.makeProvider(a); _ = &p; }\n" },
    .{ .path = "src/inline_import_test.zig", .body = "test { var p = @import(\"helpers/ack.zig\").makeProvider(a); _ = &p; }\n" },
    // ... and through a second hop
    .{ .path = "src/relay.zig", .body = "const ack = @import(\"helpers/ack.zig\");\npub fn relay(a: Allocator) MockProvider {\n    return ack.makeProvider(a);\n}\n" },
    .{ .path = "src/uses_relay_test.zig", .body = "const r = @import(\"relay.zig\");\ntest { var p = r.relay(a); _ = &p; }\n" },
    // F-0082 r2: quoted identifiers name the same field / method as the bare form
    .{ .path = "src/quoted_field_test.zig", .body = "test { var p = MockProvider.init(a, \"t\"); p.@\"validate_broadcasts\" = false; }\n" },
    .{ .path = "src/quoted_ctor_test.zig", .body = "test { var p = MockProvider.@\"initAlwaysAck\"(a, \"t\"); _ = &p; }\n" },
    // ... including one spelled with an escape, which is not normalised
    .{ .path = "src/quoted_escape_test.zig", .body = "test { var p = MockProvider.init(a, \"t\"); p.@\"validate\\x5fbroadcasts\" = false; }\n" },
    // F-0082 r2: `= true` that does not end the expression is not a literal true
    .{ .path = "src/true_and_false_test.zig", .body = "test { var p = MockProvider.init(a, \"t\"); p.validate_broadcasts = true and false; }\n" },
    // F-0082 r3: `@"true"` is a user identifier, not the literal `true`
    .{ .path = "src/quoted_true_field_test.zig", .body = "const @\"true\" = false;\ntest { var p = MockProvider.init(a, \"t\"); p.validate_broadcasts = @\"true\"; }\n" },
    .{ .path = "src/quoted_true_enable_test.zig", .body = "const @\"true\" = false;\ntest { var p = MockProvider.init(a, \"t\"); p.enableBroadcastValidation(@\"true\"); }\n" },
};

// Negative controls: none of these opt out, so none may be flagged.
const CLEAN_FIXTURES = [_]Fixture{
    .{ .path = "src/clean_test.zig", .body = "// validate_broadcasts default-on; initAlwaysAck named only in a comment\ntest { var p = MockProvider.init(a, \"t\"); p.enableBroadcastValidation(true); p.validate_broadcasts = true; }\n" },
    .{ .path = "src/uses_clean_name_test.zig", .body = "const ack = @import(\"helpers/ack.zig\");\ntest { _ = ack.ANSWER; }\n" },
};

test "always-ack allowlist: the scan flags every bypass shape and no clean file (F-0082)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    for (BYPASS_FIXTURES ++ CLEAN_FIXTURES) |f| {
        if (std.fs.path.dirname(f.path)) |d| try tmp.dir.createDirPath(io, d);
        try tmp.dir.writeFile(io, .{ .sub_path = f.path, .data = f.body });
    }
    const root = try tmp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(root);

    const usage = try filesUsingAlwaysAck(allocator, root);
    defer freeList(allocator, usage);

    var ok = true;
    for (BYPASS_FIXTURES) |f| {
        if (!listContains(usage, f.path)) {
            std.debug.print("always-ack bypass shape not flagged: {s}\n", .{f.path});
            ok = false;
        }
    }
    for (CLEAN_FIXTURES) |f| {
        if (listContains(usage, f.path)) {
            std.debug.print("clean file wrongly flagged: {s}\n", .{f.path});
            ok = false;
        }
    }
    try std.testing.expect(ok);
}

fn listContains(list: []const []u8, item: []const u8) bool {
    for (list) |x| {
        if (std.mem.eql(u8, x, item)) return true;
    }
    return false;
}
