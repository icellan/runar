//! F-0204 / F-0250: the artifact's `scriptCodeParams` and `scriptCodePaths`,
//! computed from the final ANF exactly as the TS reference
//! (packages/runar-ir-schema/src/script-code-params.ts, which documents the
//! rules) does.

const std = @import("std");
const types = @import("../ir/types.zig");
const stack_lower = @import("../passes/stack_lower.zig");

/// Which part of the locking script the Sig or SigHashPreimage param `param`
/// of public method `method` is checked against: `separator` is the position
/// in `codeSeparatorIndices` of the last OP_CODESEPARATOR executed before the
/// check, `whole` or `undecided`.
pub const ScriptCodeParam = struct { method: []const u8, param: []const u8, separator: i64 };

/// Sig params of public method `method` that one path through it checks
/// together. No `params`: nothing is known.
pub const ScriptCodePath = struct { method: []const u8, params: []const []const u8 };

/// What the artifact records; an empty slice = the artifact leaves the field out.
pub const Result = struct {
    params: []const ScriptCodeParam = &.{},
    paths: []const ScriptCodePath = &.{},
};

/// Sig params checked together, as ascending positions among the method's Sig params.
const Path = []const usize;
/// More paths than this: record one empty path.
const max_paths: usize = 64;

/// No OP_CODESEPARATOR ran before the check.
const whole: i64 = -1;
/// Checked against more than one part of the script, whatever path a spend takes.
const undecided: i64 = -2;
/// In a Taint: on another path the value holds none of these params.
const maybe: []const u8 = "?";

const Taint = []const []const u8;
const Error = error{OutOfMemory};

/// What each binding (and each `load_param` name) may hold, as the public
/// method's own param names.
const Env = struct {
    refs: std.StringHashMapUnmanaged(Taint) = .empty,
    params: std.StringHashMapUnmanaged(Taint) = .empty,

    fn of(self: *const Env, name: []const u8) Taint {
        return self.refs.get(name) orelse &.{};
    }

    fn clone(self: *const Env, a: std.mem.Allocator) Error!Env {
        return .{ .refs = try self.refs.clone(a), .params = self.params };
    }

    fn merge(self: *Env, a: std.mem.Allocator, other: *const Env) Error!void {
        var own = self.refs.iterator();
        while (own.next()) |e| e.value_ptr.* = try join(a, e.value_ptr.*, other.of(e.key_ptr.*));
        var it = other.refs.iterator();
        while (it.next()) |e| {
            if (!self.refs.contains(e.key_ptr.*)) try self.refs.put(a, e.key_ptr.*, try join(a, &.{}, e.value_ptr.*));
        }
    }

    fn size(self: *const Env) usize {
        var total: usize = 0;
        var it = self.refs.valueIterator();
        while (it.next()) |t| total += t.len;
        return total;
    }
};

fn contains(t: Taint, name: []const u8) bool {
    for (t) |n| if (std.mem.eql(u8, n, name)) return true;
    return false;
}

fn unite(a: std.mem.Allocator, x: Taint, y: Taint) Error!Taint {
    var out: std.ArrayListUnmanaged([]const u8) = .empty;
    try out.appendSlice(a, x);
    for (y) |n| if (!contains(out.items, n)) try out.append(a, n);
    return out.items;
}

/// What a value holds after two paths meet.
fn join(a: std.mem.Allocator, x: Taint, y: Taint) Error!Taint {
    const both = try unite(a, x, y);
    return if ((x.len == 0) == (y.len == 0)) both else unite(a, both, &.{maybe});
}

const Site = struct { param: []const u8, state: i64 };

/// A check of a param of type `name`, or of the param `name` itself, at a separator.
const Check = struct {
    kind: enum { of_type, of_param },
    name: []const u8,
    state: i64,

    fn eql(x: Check, y: Check) bool {
        return x.kind == y.kind and x.state == y.state and std.mem.eql(u8, x.name, y.name);
    }
};

fn made(checks: []const Check, c: Check) bool {
    for (checks) |m| if (m.eql(c)) return true;
    return false;
}

const Walk = struct {
    /// Arena: everything here is freed at once by the caller.
    a: std.mem.Allocator,
    program: types.ANFProgram,
    raw_separator: bool = false,
    /// Separators written so far, in script order.
    emitted: i64 = 0,
    /// One separator at the start of the script serves every method.
    prologue: bool = false,
    sites: std.ArrayListUnmanaged(Site) = .empty,
    preimages: std.ArrayListUnmanaged(Taint) = .empty,
    method: types.ANFMethod = undefined,
    /// The checks every path so far has made.
    must: []const Check = &.{},
    paths: []const Path = &.{&.{}},
    /// There were more than `max_paths`.
    paths_unknown: bool = false,

    fn helper(self: *const Walk, name: []const u8) ?types.ANFMethod {
        for (self.program.methods) |m| {
            if (!m.is_public and !std.mem.eql(u8, m.name, "constructor") and std.mem.eql(u8, m.name, name)) return m;
        }
        return null;
    }

    /// Whether a body (helpers included) contains a check_preimage; also notes
    /// a raw_script that holds the byte 0xab. The validator rejects recursion.
    fn hasCheck(self: *Walk, body: []const types.ANFBinding) bool {
        var found = false;
        for (body) |b| {
            switch (b.value) {
                .check_preimage => found = true,
                .raw_script => |r| {
                    var i: usize = 0;
                    while (i + 2 <= r.bytes.len) : (i += 2) {
                        if (std.ascii.eqlIgnoreCase(r.bytes[i .. i + 2], "ab")) self.raw_separator = true;
                    }
                },
                .@"if" => |iff| {
                    if (self.hasCheck(iff.then)) found = true;
                    if (self.hasCheck(iff.@"else")) found = true;
                },
                .loop => |lp| if (self.hasCheck(lp.body)) {
                    found = true;
                },
                .method_call => |mc| if (self.helper(mc.method)) |h| {
                    if (self.hasCheck(stack_lower.methodBindings(h))) found = true;
                },
                else => {},
            }
        }
        return found;
    }

    fn check(self: *Walk, params: Taint, state: i64) Error!void {
        for (params) |p| try self.sites.append(self.a, .{ .param = p, .state = state });
        if (contains(params, maybe) or state == undecided) return;
        for (params) |p| {
            try self.note(.{ .kind = .of_type, .name = typeName(self.method, p), .state = state });
            if (params.len == 1) try self.note(.{ .kind = .of_param, .name = p, .state = state });
        }
    }

    /// Keeps the distinct paths that do not hold all params of another one.
    fn setPaths(self: *Walk, next: []const Path) Error!void {
        var least: std.ArrayListUnmanaged(Path) = .empty;
        for (next, 0..) |p, i| {
            const covers = for (next, 0..) |q, j| {
                if (i == j or !holds(p, q)) continue;
                // Of two equal paths, the first one stays.
                if (q.len < p.len or j < i) break true;
            } else false;
            if (!covers) try least.append(self.a, p);
        }
        if (least.items.len > max_paths) self.paths_unknown = true;
        self.paths = if (self.paths_unknown) &.{&.{}} else least.items;
    }

    /// A signature check that reads one of `params`.
    fn extendPaths(self: *Walk, params: Taint) Error!void {
        if (params.len == 0 or self.paths_unknown) return;
        var next: std.ArrayListUnmanaged(Path) = .empty;
        for (self.paths) |path| {
            for (params) |p| {
                const i = sigPosition(self.method, p) orelse {
                    try next.append(self.a, path);
                    continue;
                };
                if (std.mem.indexOfScalar(usize, path, i) != null) {
                    try next.append(self.a, path);
                    continue;
                }
                const longer = try self.a.alloc(usize, path.len + 1);
                @memcpy(longer[0..path.len], path);
                longer[path.len] = i;
                std.mem.sort(usize, longer, {}, std.sort.asc(usize));
                try next.append(self.a, longer);
            }
        }
        try self.setPaths(next.items);
    }

    fn note(self: *Walk, c: Check) Error!void {
        if (made(self.must, c)) return;
        const grown = try self.a.alloc(Check, self.must.len + 1);
        @memcpy(grown[0..self.must.len], self.must);
        grown[self.must.len] = c;
        self.must = grown;
    }

    /// Whether every path checks this param, or this type, at two parts.
    fn conflicts(self: *const Walk, of_type: bool, name: []const u8) bool {
        var n: usize = 0;
        for (self.must) |c| {
            if ((c.kind == .of_type) == of_type and std.mem.eql(u8, c.name, name)) n += 1;
        }
        return n > 1;
    }

    fn lastOf(body: []const types.ANFBinding, env: *const Env) Taint {
        return if (body.len == 0) &.{} else env.of(body[body.len - 1].name);
    }

    /// Walks one body; returns the separator in force after it.
    fn walk(self: *Walk, body: []const types.ANFBinding, env: *Env, at: i64) Error!i64 {
        var state = at;
        // Array literals of this body, element by element: checkMultiSig checks them all.
        var elements: std.StringHashMapUnmanaged([]const Taint) = .empty;
        for (body) |b| {
            var out: Taint = &.{};
            switch (b.value) {
                .load_const => |lc| switch (lc.value) {
                    .string => |s| if (std.mem.startsWith(u8, s, "@ref:")) {
                        out = env.of(s["@ref:".len..]);
                    },
                    else => {},
                },
                .load_param => |lp| out = env.params.get(lp.name) orelse &.{},
                .array_literal => |al| {
                    const parts = try self.a.alloc(Taint, al.elements.len);
                    for (al.elements, parts) |e, *part| {
                        part.* = env.of(e);
                        out = try unite(self.a, out, part.*);
                    }
                    try elements.put(self.a, b.name, parts);
                },
                .bin_op => |o| out = try unite(self.a, env.of(o.left), env.of(o.right)),
                .unary_op => |o| out = env.of(o.operand),
                .call => |c| if (std.mem.eql(u8, c.func, "checkSig") or std.mem.eql(u8, c.func, "checkMultiSig")) {
                    if (c.args.len > 0) {
                        const read = env.of(c.args[0]);
                        try self.check(read, state);
                        for (elements.get(c.args[0]) orelse &.{read}) |t| try self.extendPaths(t);
                    }
                } else for (c.args) |arg| {
                    out = try unite(self.a, out, env.of(arg));
                },
                .check_preimage => |cp| {
                    if (!self.prologue) {
                        state = self.emitted;
                        self.emitted += 1;
                    }
                    try self.preimages.append(self.a, env.of(cp.preimage));
                    try self.check(env.of(cp.preimage), state);
                },
                .method_call => |mc| if (self.helper(mc.method)) |h| {
                    var inner = Env{};
                    for (h.params, 0..) |p, i| {
                        if (i < mc.args.len) try inner.params.put(self.a, p.name, env.of(mc.args[i]));
                    }
                    const helper_body = stack_lower.methodBindings(h);
                    state = try self.walk(helper_body, &inner, state);
                    out = lastOf(helper_body, &inner);
                },
                .@"if" => |iff| {
                    var else_env = try env.clone(self.a);
                    const before_must = self.must;
                    const before_paths = self.paths;
                    const then_state = try self.walk(iff.then, env, state);
                    const after_then = self.must;
                    self.must = before_must;
                    const then_paths = self.paths;
                    self.paths = before_paths;
                    const else_state = try self.walk(iff.@"else", &else_env, state);
                    var both: std.ArrayListUnmanaged(Check) = .empty;
                    for (self.must) |c| if (made(after_then, c)) try both.append(self.a, c);
                    self.must = both.items;
                    try self.setPaths(try std.mem.concat(self.a, Path, &.{ then_paths, self.paths }));
                    out = try join(self.a, lastOf(iff.then, env), lastOf(iff.@"else", &else_env));
                    try env.merge(self.a, &else_env);
                    state = if (then_state == else_state) then_state else undecided;
                },
                .loop => |lp| if (self.hasCheck(lp.body)) {
                    for (0..lp.count) |_| state = try self.walk(lp.body, env, state);
                } else if (lp.count > 0) {
                    // No separator inside: repeat only until the aliases settle.
                    var size: ?usize = null;
                    while (true) {
                        const before = try env.clone(self.a);
                        _ = try self.walk(lp.body, env, state);
                        try env.merge(self.a, &before);
                        const total = env.size();
                        if (size != null and size.? == total) break;
                        size = total;
                    }
                },
                else => {},
            }
            try env.refs.put(self.a, b.name, out);
        }
        return state;
    }

    fn run(self: *Walk) Error!Result {
        self.emitted = 0;
        var out: std.ArrayListUnmanaged(ScriptCodeParam) = .empty;
        var together: std.ArrayListUnmanaged(ScriptCodePath) = .empty;
        for (self.program.methods) |m| {
            if (!isEntryPoint(m)) continue;
            self.sites.clearRetainingCapacity();
            self.preimages.clearRetainingCapacity();
            self.method = m;
            self.must = &.{};
            self.paths = &.{&.{}};
            self.paths_unknown = false;
            var env = Env{};
            for (m.params) |p| {
                const own = try self.a.alloc([]const u8, 1);
                own[0] = p.name;
                try env.params.put(self.a, p.name, own);
            }
            _ = try self.walk(stack_lower.methodBindings(m), &env, if (self.prologue) 0 else whole);
            const supplied = for (self.preimages.items) |t| {
                if (t.len != 1 or !isTyped(m, t[0], "SigHashPreimage")) break false;
            } else true;
            if (!supplied) continue;
            const own_start = out.items.len;
            var branch_dependent = false;
            // The first part seen per type, and whether another one was.
            var part_of = [2]?i64{ null, null };
            var several = [2]bool{ false, false };
            for (m.params) |p| {
                const kind: usize = if (isTyped(m, p.name, "Sig")) 0 else if (isTyped(m, p.name, "SigHashPreimage")) 1 else continue;
                var separator: ?i64 = null;
                var sees_undecided = false;
                for (self.sites.items) |s| {
                    if (!std.mem.eql(u8, s.param, p.name)) continue;
                    if (s.state == undecided) sees_undecided = true;
                    separator = if (separator == null or separator.? == s.state) s.state else undecided;
                }
                const sep = separator orelse continue;
                if (sees_undecided or (sep == undecided and !self.conflicts(false, p.name))) branch_dependent = true;
                if (part_of[kind] != null and part_of[kind].? != sep) several[kind] = true;
                part_of[kind] = sep;
                try out.append(self.a, .{ .method = m.name, .param = p.name, .separator = sep });
            }
            for ([_][]const u8{ "Sig", "SigHashPreimage" }, several) |type_name, differs| {
                if (differs and !self.conflicts(true, type_name)) branch_dependent = true;
            }
            if (branch_dependent) {
                out.shrinkRetainingCapacity(own_start);
                continue;
            }
            if (!several[0]) continue;
            const sorted = try self.a.dupe(Path, self.paths);
            std.mem.sort(Path, sorted, {}, pathBefore);
            for (sorted) |path| {
                const names = try self.a.alloc([]const u8, path.len);
                for (path, names) |at, *name| {
                    var i: usize = 0;
                    for (m.params) |p| {
                        if (!isTyped(m, p.name, "Sig")) continue;
                        if (i == at) name.* = p.name;
                        i += 1;
                    }
                }
                try together.append(self.a, .{ .method = m.name, .params = names });
            }
        }
        return .{ .params = out.items, .paths = together.items };
    }
};

/// Whether path `p` has every param of path `q`.
fn holds(p: Path, q: Path) bool {
    for (q) |i| if (std.mem.indexOfScalar(usize, p, i) == null) return false;
    return true;
}

fn pathBefore(_: void, x: Path, y: Path) bool {
    return std.mem.order(usize, x, y) == .lt;
}

/// The position of `param` among the method's Sig params, or null for another param.
fn sigPosition(m: types.ANFMethod, param: []const u8) ?usize {
    var i: usize = 0;
    for (m.params) |p| {
        if (!isTyped(m, p.name, "Sig")) continue;
        if (std.mem.eql(u8, p.name, param)) return i;
        i += 1;
    }
    return null;
}

fn isEntryPoint(m: types.ANFMethod) bool {
    return m.is_public and !std.mem.eql(u8, m.name, "constructor");
}

fn typeName(m: types.ANFMethod, param: []const u8) []const u8 {
    for (m.params) |p| {
        if (std.mem.eql(u8, p.name, param)) return if (p.type_name.len > 0) p.type_name else types.runarTypeToString(p.type_info);
    }
    return "";
}

fn isTyped(m: types.ANFMethod, param: []const u8, type_name: []const u8) bool {
    return std.mem.eql(u8, typeName(m, param), type_name);
}

/// `scriptCodeParams` and `scriptCodePaths` for a program whose script holds
/// `code_separator_count` OP_CODESEPARATORs. The result lives in `arena` (names
/// borrow from the program).
pub fn scriptCodeParams(arena: std.mem.Allocator, program: types.ANFProgram, code_separator_count: usize) Error!Result {
    if (code_separator_count == 0) return .{};
    var w = Walk{ .a = arena, .program = program };
    for (program.methods) |m| _ = w.hasCheck(stack_lower.methodBindings(m));
    if (w.raw_separator) return .{};
    const stateful = program.parent_class == .stateful_smart_contract;
    var result = try w.run();
    if (w.emitted != @as(i64, @intCast(code_separator_count))) {
        if (!stateful or code_separator_count != 1) return .{};
        w.prologue = true;
        result = try w.run();
    }
    if (stateful) {
        const same = for (result.params) |e| {
            if (e.separator != legacySeparator(program, e.method, code_separator_count)) break false;
        } else true;
        if (same) return .{};
    }
    return result;
}

/// The separator an SDK picks by the method's position when the field is absent.
fn legacySeparator(program: types.ANFProgram, method: []const u8, count: usize) i64 {
    var i: usize = 0;
    for (program.methods) |m| {
        if (!isEntryPoint(m)) continue;
        if (std.mem.eql(u8, m.name, method)) return if (i < count) @intCast(i) else 0;
        i += 1;
    }
    return 0;
}
