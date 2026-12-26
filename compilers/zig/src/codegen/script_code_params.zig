//! F-0204 / F-0250: the artifact's `scriptCodeParams`, computed from the final
//! ANF exactly as the TS reference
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

/// No OP_CODESEPARATOR ran before the check.
const whole: i64 = -1;
/// Checked against more than one part of the script.
const undecided: i64 = -2;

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
        var it = other.refs.iterator();
        while (it.next()) |e| try self.refs.put(a, e.key_ptr.*, try unite(a, self.of(e.key_ptr.*), e.value_ptr.*));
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

const Site = struct { param: []const u8, state: i64 };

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
    }

    fn lastOf(body: []const types.ANFBinding, env: *const Env) Taint {
        return if (body.len == 0) &.{} else env.of(body[body.len - 1].name);
    }

    /// Walks one body; returns the separator in force after it.
    fn walk(self: *Walk, body: []const types.ANFBinding, env: *Env, at: i64) Error!i64 {
        var state = at;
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
                .array_literal => |al| for (al.elements) |e| {
                    out = try unite(self.a, out, env.of(e));
                },
                .bin_op => |o| out = try unite(self.a, env.of(o.left), env.of(o.right)),
                .unary_op => |o| out = env.of(o.operand),
                .call => |c| if (std.mem.eql(u8, c.func, "checkSig") or std.mem.eql(u8, c.func, "checkMultiSig")) {
                    if (c.args.len > 0) try self.check(env.of(c.args[0]), state);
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
                    const then_state = try self.walk(iff.then, env, state);
                    const else_state = try self.walk(iff.@"else", &else_env, state);
                    try env.merge(self.a, &else_env);
                    out = try unite(self.a, lastOf(iff.then, env), lastOf(iff.@"else", env));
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

    fn run(self: *Walk, out: *std.ArrayListUnmanaged(ScriptCodeParam)) Error!void {
        self.emitted = 0;
        out.clearRetainingCapacity();
        for (self.program.methods) |m| {
            if (!isEntryPoint(m)) continue;
            self.sites.clearRetainingCapacity();
            self.preimages.clearRetainingCapacity();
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
            for (m.params) |p| {
                if (!isTyped(m, p.name, "Sig") and !isTyped(m, p.name, "SigHashPreimage")) continue;
                var separator: ?i64 = null;
                for (self.sites.items) |s| {
                    if (!std.mem.eql(u8, s.param, p.name)) continue;
                    separator = if (separator == null or separator.? == s.state) s.state else undecided;
                    if (separator.? == undecided) break;
                }
                if (separator) |sep| try out.append(self.a, .{ .method = m.name, .param = p.name, .separator = sep });
            }
        }
    }
};

fn isEntryPoint(m: types.ANFMethod) bool {
    return m.is_public and !std.mem.eql(u8, m.name, "constructor");
}

fn isTyped(m: types.ANFMethod, param: []const u8, type_name: []const u8) bool {
    for (m.params) |p| {
        if (std.mem.eql(u8, p.name, param)) {
            const actual = if (p.type_name.len > 0) p.type_name else types.runarTypeToString(p.type_info);
            return std.mem.eql(u8, actual, type_name);
        }
    }
    return false;
}

/// `scriptCodeParams` for a program whose script holds `code_separator_count`
/// OP_CODESEPARATORs. Empty = the artifact leaves the field out. The result
/// lives in `arena` (names borrow from the program).
pub fn scriptCodeParams(arena: std.mem.Allocator, program: types.ANFProgram, code_separator_count: usize) Error![]const ScriptCodeParam {
    if (code_separator_count == 0) return &.{};
    var w = Walk{ .a = arena, .program = program };
    for (program.methods) |m| _ = w.hasCheck(stack_lower.methodBindings(m));
    if (w.raw_separator) return &.{};
    const stateful = program.parent_class == .stateful_smart_contract;
    var entries: std.ArrayListUnmanaged(ScriptCodeParam) = .empty;
    try w.run(&entries);
    if (w.emitted != @as(i64, @intCast(code_separator_count))) {
        if (!stateful or code_separator_count != 1) return &.{};
        w.prologue = true;
        try w.run(&entries);
    }
    if (stateful) {
        const same = for (entries.items) |e| {
            if (e.separator != legacySeparator(program, e.method, code_separator_count)) break false;
        } else true;
        if (same) return &.{};
    }
    return entries.items;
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
