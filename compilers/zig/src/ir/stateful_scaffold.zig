//! N-101: the scaffolding StatefulSmartContract lowering injects, re-derived
//! for `compile-ir` input.
//!
//! `compile-ir` skips the frontend, so a program labelled (or, per N-087,
//! inferred) StatefulSmartContract could omit or fake the scaffolding ANF
//! lowering injects into every public method and compile to an
//! anyone-can-spend script: F-107's attack body compiled to `76767b8777`. For
//! each public method this re-derives what the frontend would inject (the
//! TypeScript reference is packages/runar-compiler/src/passes/stateful-scaffold.ts):
//!
//!   prologue      assert(checkPreimage(txPreimage)), the sighash-type assert
//!                 and, when the contract has mutable properties,
//!                 deserialize_state
//!   user code     free
//!   continuation  when the method mutates state or declares outputs: the
//!                 _newAmount floor (single-output form), the change output
//!                 and the hashOutputs comparison over every output in order
//!
//! and refuses the program, with the diagnostics all seven tiers share
//! (conformance/negatives/ir-stateful-scaffold-cases.json, message in
//! required_fields.lastDiagnostic()), when (1) the auto-injected parameters,
//! (2) the prologue or (3) the continuation differ, or (4) a scaffolding
//! binding, or an output the continuation commits to, is bound more than once
//! or shares a property or parameter name, or (5) a name the method or a private
//! method it reaches uses can take or drop one of those values.

const std = @import("std");
const types = @import("types.zig");
const required_fields = @import("required_fields.zig");

pub const Error = error{ StatefulScaffoldMismatch, OutOfMemory };

const sighash_default: i32 = 0x41;

/// N-038: whether a method's continuation commits (and its ABI takes) the
/// change output. Under a SIGHASH_SINGLE base BIP-143 commits hashOutputs to
/// hash256(output[inputIndex]) only, so the change output is not part of the
/// committed set and the method takes no `_changePKH` / `_changeAmount`.
pub fn includesChange(needs_change: bool, sighash_type: ?i32) bool {
    return needs_change and ((sighash_type orelse sighash_default) & 0x1f) != 0x03;
}

/// Whether a public stateful method produces a continuation (mutates state or
/// declares outputs, at any depth and through private method_calls). The
/// artifact's `isTerminal` is its negation.
pub fn hasContinuation(alloc: std.mem.Allocator, methods: []const types.ANFMethod, bindings: []const types.ANFBinding) Error!bool {
    var fx: Effects = .{};
    var visited: std.ArrayListUnmanaged([]const u8) = .empty;
    defer visited.deinit(alloc);
    try walkEffects(alloc, methods, bindings, &fx, &visited);
    return fx.mutates or fx.state or fx.data;
}

const Ref = union(enum) { local: usize, outside: []const u8 };

const Kind = enum { load_param, load_const_int, load_const_str, check_preimage, assert, call, bin_op, deserialize_state, get_state_script, update_prop, @"if" };

/// One expected scaffolding binding. Refs to other expected bindings are
/// indices into the builder's arena; refs to the user's output bindings are
/// their names.
const Exp = struct {
    kind: Kind,
    text: []const u8 = "",
    int: i128 = 0,
    refs: [3]Ref = undefined,
    nrefs: usize = 0,
    flag: i32 = sighash_default,
    bytes_result: bool = false,
    then_id: usize = 0,
    else_id: usize = 0,
};

const Builder = struct {
    alloc: std.mem.Allocator,
    arena: std.ArrayListUnmanaged(Exp) = .empty,

    fn add(self: *Builder, e: Exp) Error!usize {
        try self.arena.append(self.alloc, e);
        return self.arena.items.len - 1;
    }

    fn emit(self: *Builder, seq: *std.ArrayListUnmanaged(usize), e: Exp) Error!Ref {
        const id = try self.add(e);
        try seq.append(self.alloc, id);
        return .{ .local = id };
    }
};

fn refs1(a: Ref) [3]Ref {
    return .{ a, undefined, undefined };
}
fn refs2(a: Ref, b: Ref) [3]Ref {
    return .{ a, b, undefined };
}

fn param(name: []const u8) Exp {
    return .{ .kind = .load_param, .text = name };
}
fn call1(func: []const u8, a: Ref) Exp {
    return .{ .kind = .call, .text = func, .refs = refs1(a), .nrefs = 1 };
}
fn call2(func: []const u8, a: Ref, b: Ref) Exp {
    return .{ .kind = .call, .text = func, .refs = refs2(a, b), .nrefs = 2 };
}
fn binop(op: []const u8, l: Ref, r: Ref, bytes: bool) Exp {
    return .{ .kind = .bin_op, .text = op, .refs = refs2(l, r), .nrefs = 2, .bytes_result = bytes };
}
fn assertOf(r: Ref) Exp {
    return .{ .kind = .assert, .refs = refs1(r), .nrefs = 1 };
}

fn prologue(b: *Builder, seq: *std.ArrayListUnmanaged(usize), sighash_mode: i32, has_mutable_state: bool) Error!void {
    const pre = try b.emit(seq, param("txPreimage"));
    const checked_pre = try b.emit(seq, .{ .kind = .check_preimage, .refs = refs1(pre), .nrefs = 1, .flag = sighash_mode });
    _ = try b.emit(seq, assertOf(checked_pre));
    const p2 = try b.emit(seq, param("txPreimage"));
    const typ = try b.emit(seq, call1("extractSigHashType", p2));
    const want = try b.emit(seq, .{ .kind = .load_const_int, .int = sighash_mode });
    const ok = try b.emit(seq, binop("===", typ, want, false));
    _ = try b.emit(seq, assertOf(ok));
    if (has_mutable_state) {
        const p3 = try b.emit(seq, param("txPreimage"));
        _ = try b.emit(seq, .{ .kind = .deserialize_state, .refs = refs1(p3), .nrefs = 1 });
    }
}

/// D25: the hidden state field of a 'bind' contract (passes/continuation_binding.zig).
pub const TWIN_BINDING_FIELD = "_spentOutpointHash";

fn continuation(b: *Builder, seq: *std.ArrayListUnmanaged(usize), needs_change: bool, includes_change: bool, state_out: []const *const types.ANFBinding, data_out: []const *const types.ANFBinding, binds_outpoint: bool) Error!void {
    if (!needs_change) return;
    if (state_out.len == 0) {
        const p = try b.emit(seq, param("txPreimage"));
        const amount = try b.emit(seq, call1("extractAmount", p));
        const na = try b.emit(seq, param("_newAmount"));
        const ok = try b.emit(seq, binop(">=", na, amount, false));
        _ = try b.emit(seq, assertOf(ok));
    }
    // N-038: no change segment under a SIGHASH_SINGLE base.
    var change: ?Ref = null;
    if (includes_change) {
        const pkh = try b.emit(seq, param("_changePKH"));
        const amt = try b.emit(seq, param("_changeAmount"));
        const zero = try b.emit(seq, .{ .kind = .load_const_int, .int = 0 });
        const non_zero = try b.emit(seq, binop("!==", amt, zero, false));
        const then_id = try b.add(call2("buildChangeOutput", pkh, amt));
        const else_id = try b.add(.{ .kind = .load_const_str, .text = "" });
        change = try b.emit(seq, .{ .kind = .@"if", .refs = refs1(non_zero), .nrefs = 1, .then_id = then_id, .else_id = else_id });
    }

    var acc: Ref = undefined;
    if (state_out.len > 0) {
        acc = .{ .outside = state_out[0].name };
        for (state_out[1..]) |o| acc = try b.emit(seq, call2("cat", acc, .{ .outside = o.name }));
    } else {
        // D25: a 'bind' contract's auto-continuation records the spent outpoint
        // (emitOutpointBinding + update_prop in stateful-scaffold.ts).
        if (binds_outpoint) {
            const op_pre = try b.emit(seq, param("txPreimage"));
            const outpoint = try b.emit(seq, call1("extractOutpoint", op_pre));
            const h = try b.emit(seq, call1("sha256", outpoint));
            _ = try b.emit(seq, .{ .kind = .update_prop, .text = TWIN_BINDING_FIELD, .refs = refs1(h), .nrefs = 1 });
        }
        const script = try b.emit(seq, .{ .kind = .get_state_script });
        const p = try b.emit(seq, param("txPreimage"));
        const na = try b.emit(seq, param("_newAmount"));
        acc = try b.emit(seq, .{ .kind = .call, .text = "computeStateOutput", .refs = .{ p, script, na }, .nrefs = 3 });
    }
    for (data_out) |o| acc = try b.emit(seq, call2("cat", acc, .{ .outside = o.name }));
    if (change) |c| acc = try b.emit(seq, call2("cat", acc, c));
    const hash = try b.emit(seq, call1("hash256", acc));
    const p = try b.emit(seq, param("txPreimage"));
    const out_hash = try b.emit(seq, call1("extractOutputHash", p));
    const eq = try b.emit(seq, binop("===", hash, out_hash, true));
    _ = try b.emit(seq, assertOf(eq));
}

fn isStateOutput(v: types.ANFValue) bool {
    return v == .add_output or v == .add_raw_output;
}
fn isDataOutput(v: types.ANFValue) bool {
    return v == .add_data_output;
}

fn contains(bindings: []const types.ANFBinding, comptime pred: fn (types.ANFValue) bool) bool {
    for (bindings) |b| {
        if (pred(b.value)) return true;
        switch (b.value) {
            .@"if" => |v| if (contains(v.then, pred) or contains(v.@"else", pred)) return true,
            .loop => |v| if (contains(v.body, pred)) return true,
            else => {},
        }
    }
    return false;
}

/// F-0987: the kind of the first output intrinsic inside a loop body, at any
/// depth. The continuation commits to top-level and if-arm outputs only, so
/// this is the source validator's R-127 rule, re-derived for `--ir`. (An output
/// reached through a method_call is refused by stack lowering.)
fn loopBodyOutput(bindings: []const types.ANFBinding, in_loop: bool) ?[]const u8 {
    for (bindings) |b| {
        switch (b.value) {
            .add_output => if (in_loop) return "add_output",
            .add_raw_output => if (in_loop) return "add_raw_output",
            .add_data_output => if (in_loop) return "add_data_output",
            .@"if" => |v| {
                if (loopBodyOutput(v.then, in_loop)) |k| return k;
                if (loopBodyOutput(v.@"else", in_loop)) |k| return k;
            },
            .loop => |v| if (loopBodyOutput(v.body, true)) |k| return k,
            else => {},
        }
    }
    return null;
}

/// F-0987 sibling: the first `if` arm, at any depth, whose value does not commit to its
/// outputs. The continuation commits to an output-carrying `if` through the value
/// of the arm that ran, so ANF lowering ends each arm with the left-to-right cat of
/// its outputs (state, then data; a nested output-carrying `if` counts once), or
/// with empty bytes when it has none. Any other last binding leaves an output
/// uncommitted. A name in that chain must be bound once in the arm and must not be
/// a property, a parameter or any name made before the arm: a reader of that name
/// would otherwise take the output in its place. Names made inside an earlier `if`
/// or loop count, because lowering can leave their slots (`results`, loop bodies).
const UncommittedArm = struct { arm: []const u8, name: []const u8 };

/// `taken` holds the names in scope; this call's additions are popped on return.
fn uncommittedArm(alloc: std.mem.Allocator, bindings: []const types.ANFBinding, taken: *std.ArrayListUnmanaged([]const u8)) Error!?UncommittedArm {
    const mark = taken.items.len;
    defer taken.shrinkRetainingCapacity(mark);
    for (bindings, 0..) |b, i| {
        switch (b.value) {
            .@"if" => |v| {
                const self = bindings[i .. i + 1];
                if (contains(self, isStateOutput) or contains(self, isDataOutput)) {
                    if (!try armCommitsItsOutputs(alloc, v.then, taken.items)) return .{ .arm = "then", .name = b.name };
                    if (!try armCommitsItsOutputs(alloc, v.@"else", taken.items)) return .{ .arm = "else", .name = b.name };
                }
                if (try uncommittedArm(alloc, v.then, taken)) |hit| return hit;
                if (try uncommittedArm(alloc, v.@"else", taken)) |hit| return hit;
            },
            .loop => |v| if (try uncommittedArm(alloc, v.body, taken)) |hit| return hit,
            else => {},
        }
        try appendMadeNames(alloc, taken, bindings[i .. i + 1]);
    }
    return null;
}

/// Every name the bindings make: their own, `if` results, loop variables and
/// what nested bodies make.
fn appendMadeNames(alloc: std.mem.Allocator, names: *std.ArrayListUnmanaged([]const u8), bindings: []const types.ANFBinding) Error!void {
    for (bindings) |b| {
        try names.append(alloc, b.name);
        switch (b.value) {
            .@"if" => |v| {
                for (v.results) |r| try names.append(alloc, r);
                try appendMadeNames(alloc, names, v.then);
                try appendMadeNames(alloc, names, v.@"else");
            },
            .loop => |v| {
                try names.append(alloc, v.iter_var);
                try appendMadeNames(alloc, names, v.body);
            },
            else => {},
        }
    }
}

fn isTaken(taken: []const []const u8, name: []const u8) bool {
    for (taken) |t| {
        if (std.mem.eql(u8, t, name)) return true;
    }
    return false;
}

fn armCommitsItsOutputs(alloc: std.mem.Allocator, arm: []const types.ANFBinding, taken: []const []const u8) Error!bool {
    if (arm.len == 0) return false;
    var outputs: std.ArrayListUnmanaged(*const types.ANFBinding) = .empty;
    defer outputs.deinit(alloc);
    for (arm, 0..) |*b, i| {
        if (contains(arm[i .. i + 1], isStateOutput)) try outputs.append(alloc, b);
    }
    for (arm, 0..) |*b, i| {
        const self = arm[i .. i + 1];
        if (contains(self, isDataOutput) and !contains(self, isStateOutput)) try outputs.append(alloc, b);
    }
    const last = arm[arm.len - 1];
    if (outputs.items.len == 0) {
        return last.value == .load_const and last.value.load_const.value == .string and last.value.load_const.value.string.len == 0;
    }
    const chain = arm[arm.len - (outputs.items.len - 1) ..];
    var acc = outputs.items[0].name;
    for (chain, outputs.items[1..]) |c, o| {
        if (c.value != .call) return false;
        const call = c.value.call;
        if (!std.mem.eql(u8, call.func, "cat") or call.args.len != 2 or
            !std.mem.eql(u8, call.args[0], acc) or !std.mem.eql(u8, call.args[1], o.name)) return false;
        acc = c.name;
    }
    if (!std.mem.eql(u8, last.name, acc)) return false;
    for (outputs.items) |o| {
        if (countName(arm, o.name) - countInside(o, o.name) != 1 or isTaken(taken, o.name)) return false;
    }
    for (chain) |c| {
        if (countName(arm, c.name) != 1 or isTaken(taken, c.name)) return false;
    }
    return true;
}

const Effects = struct { mutates: bool = false, state: bool = false, data: bool = false };

/// The frontend's side-effect summary, read off the IR (update_prop is a state
/// mutation, add_output / add_raw_output a state output, add_data_output a
/// data output) at any depth and through method_calls to private methods.
fn walkEffects(alloc: std.mem.Allocator, methods: []const types.ANFMethod, bindings: []const types.ANFBinding, fx: *Effects, visited: *std.ArrayListUnmanaged([]const u8)) Error!void {
    for (bindings) |b| {
        switch (b.value) {
            .update_prop => fx.mutates = true,
            .add_output, .add_raw_output => fx.state = true,
            .add_data_output => fx.data = true,
            .method_call => |mc| {
                for (methods) |t| {
                    if (t.is_public or std.mem.eql(u8, t.name, "constructor") or !std.mem.eql(u8, t.name, mc.method)) continue;
                    const seen = for (visited.items) |n| {
                        if (std.mem.eql(u8, n, t.name)) break true;
                    } else false;
                    if (seen) break;
                    try visited.append(alloc, t.name);
                    try walkEffects(alloc, methods, t.body, fx, visited);
                    break;
                }
            },
            .@"if" => |v| {
                try walkEffects(alloc, methods, v.then, fx, visited);
                try walkEffects(alloc, methods, v.@"else", fx, visited);
            },
            .loop => |v| try walkEffects(alloc, methods, v.body, fx, visited),
            else => {},
        }
    }
}

fn hasResultType(rt: ?[]const u8) bool {
    return if (rt) |s| s.len > 0 else false;
}

const Matcher = struct {
    b: *const Builder,
    names: []?[]const u8,

    fn ref(self: *const Matcher, r: Ref, actual: []const u8) bool {
        return switch (r) {
            .local => |id| if (self.names[id]) |n| std.mem.eql(u8, n, actual) else false,
            .outside => |n| std.mem.eql(u8, n, actual),
        };
    }

    fn binding(self: *Matcher, id: usize, act: *const types.ANFBinding) bool {
        const e = self.b.arena.items[id];
        const ok = switch (e.kind) {
            .load_param => act.value == .load_param and std.mem.eql(u8, act.value.load_param.name, e.text),
            .load_const_int => act.value == .load_const and act.value.load_const.value == .integer and act.value.load_const.value.integer == e.int,
            .load_const_str => act.value == .load_const and act.value.load_const.value == .string and std.mem.eql(u8, act.value.load_const.value.string, e.text),
            .check_preimage => act.value == .check_preimage and self.ref(e.refs[0], act.value.check_preimage.preimage) and
                (if (act.value.check_preimage.sighash_flag == 0) sighash_default else act.value.check_preimage.sighash_flag) == e.flag,
            .assert => act.value == .assert and self.ref(e.refs[0], act.value.assert.value),
            .call => blk: {
                if (act.value != .call) break :blk false;
                const c = act.value.call;
                if (!std.mem.eql(u8, c.func, e.text) or c.args.len != e.nrefs) break :blk false;
                for (c.args, 0..) |a, i| {
                    if (!self.ref(e.refs[i], a)) break :blk false;
                }
                break :blk true;
            },
            .bin_op => act.value == .bin_op and std.mem.eql(u8, act.value.bin_op.op, e.text) and
                self.ref(e.refs[0], act.value.bin_op.left) and self.ref(e.refs[1], act.value.bin_op.right) and
                (if (e.bytes_result) hasResultType(act.value.bin_op.result_type) and std.mem.eql(u8, act.value.bin_op.result_type.?, "bytes") else !hasResultType(act.value.bin_op.result_type)),
            .deserialize_state => act.value == .deserialize_state and self.ref(e.refs[0], act.value.deserialize_state.preimage),
            .get_state_script => act.value == .get_state_script,
            .update_prop => act.value == .update_prop and std.mem.eql(u8, act.value.update_prop.name, e.text) and
                self.ref(e.refs[0], act.value.update_prop.value),
            .@"if" => blk: {
                if (act.value != .@"if") break :blk false;
                const v = act.value.@"if";
                break :blk self.ref(e.refs[0], v.cond) and v.results.len == 0 and
                    v.then.len == 1 and self.binding(e.then_id, &v.then[0]) and
                    v.@"else".len == 1 and self.binding(e.else_id, &v.@"else"[0]);
            },
        };
        if (!ok) return false;
        for (self.names) |n| {
            if (n) |name| {
                if (std.mem.eql(u8, name, act.name)) return false;
            }
        }
        self.names[id] = act.name;
        return true;
    }
};

fn describe(e: Exp) []const u8 {
    return switch (e.kind) {
        .load_param, .call, .bin_op => blk: {
            const prefix = switch (e.kind) {
                .load_param => "load_param",
                .call => "call",
                else => "bin_op",
            };
            break :blk std.fmt.bufPrint(&describe_buf, "{s} {s}", .{ prefix, e.text }) catch "";
        },
        .load_const_int => std.fmt.bufPrint(&describe_buf, "load_const {d}", .{e.int}) catch "",
        .load_const_str => std.fmt.bufPrint(&describe_buf, "load_const \"{s}\"", .{e.text}) catch "",
        .check_preimage => "check_preimage",
        .assert => "assert",
        .deserialize_state => "deserialize_state",
        .get_state_script => "get_state_script",
        .update_prop => "update_prop",
        .@"if" => "if",
    };
}
var describe_buf: [128]u8 = undefined;

fn countName(bindings: []const types.ANFBinding, name: []const u8) usize {
    var n: usize = 0;
    for (bindings) |b| {
        if (std.mem.eql(u8, b.name, name)) n += 1;
        switch (b.value) {
            .@"if" => |v| {
                for (v.results) |r| {
                    if (std.mem.eql(u8, r, name)) n += 1;
                }
                n += countName(v.then, name) + countName(v.@"else", name);
            },
            .loop => |v| {
                if (std.mem.eql(u8, v.iter_var, name)) n += 1;
                n += countName(v.body, name);
            },
            else => {},
        }
    }
    return n;
}

fn countInside(b: *const types.ANFBinding, name: []const u8) usize {
    return switch (b.value) {
        .@"if" => |v| countName(v.then, name) + countName(v.@"else", name),
        .loop => |v| countName(v.body, name),
        else => 0,
    };
}

fn appendPreorder(alloc: std.mem.Allocator, out: *std.ArrayListUnmanaged(*const types.ANFBinding), bindings: []const types.ANFBinding) Error!void {
    for (bindings) |*b| {
        try out.append(alloc, b);
        switch (b.value) {
            .@"if" => |v| {
                try appendPreorder(alloc, out, v.then);
                try appendPreorder(alloc, out, v.@"else");
            },
            .loop => |v| try appendPreorder(alloc, out, v.body),
            else => {},
        }
    }
}

/// The private methods `method` reaches through method_calls, each once, in call order.
fn appendReached(alloc: std.mem.Allocator, methods: []const types.ANFMethod, bindings: []const types.ANFBinding, reached: *std.ArrayListUnmanaged(*const types.ANFMethod)) Error!void {
    for (bindings) |b| {
        switch (b.value) {
            .method_call => |mc| for (methods) |*t| {
                if (t.is_public or std.mem.eql(u8, t.name, "constructor") or !std.mem.eql(u8, t.name, mc.method)) continue;
                const seen = for (reached.items) |r| {
                    if (std.mem.eql(u8, r.name, t.name)) break true;
                } else false;
                if (seen) break;
                try reached.append(alloc, t);
                try appendReached(alloc, methods, t.body, reached);
                break;
            },
            .@"if" => |v| {
                try appendReached(alloc, methods, v.then, reached);
                try appendReached(alloc, methods, v.@"else", reached);
            },
            .loop => |v| try appendReached(alloc, methods, v.body, reached),
            else => {},
        }
    }
}

/// Every output, and every binding that concatenates the outputs of an if arm.
fn appendOutputNames(alloc: std.mem.Allocator, names: *std.ArrayListUnmanaged([]const u8), bindings: []const types.ANFBinding, in_arm: bool) Error!void {
    var outputs: usize = 0;
    for (bindings, 0..) |b, i| {
        const self = bindings[i .. i + 1];
        if (contains(self, isStateOutput) or contains(self, isDataOutput)) {
            outputs += 1;
            try names.append(alloc, b.name);
        }
    }
    if (in_arm and outputs > 1) {
        for (bindings[bindings.len - (outputs - 1) ..]) |b| try names.append(alloc, b.name);
    }
    for (bindings) |b| {
        switch (b.value) {
            .@"if" => |v| {
                try appendOutputNames(alloc, names, v.then, true);
                try appendOutputNames(alloc, names, v.@"else", true);
            },
            .loop => |v| try appendOutputNames(alloc, names, v.body, false),
            else => {},
        }
    }
}

fn isPlainName(name: []const u8) bool {
    if (name.len == 0 or !std.ascii.isAlphabetic(name[0])) return false;
    for (name) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '_') return false;
    }
    return true;
}

/// Whether `name` is bound in `m`, and only ever to `@this`.
fn isThisOnly(m: *const types.ANFMethod, name: []const u8) bool {
    for (m.params) |p| {
        if (std.mem.eql(u8, p.name, name)) return false;
    }
    const this_count = countThis(m.body, name);
    return this_count > 0 and this_count == countName(m.body, name);
}

fn countThis(bindings: []const types.ANFBinding, name: []const u8) usize {
    var n: usize = 0;
    for (bindings) |b| {
        switch (b.value) {
            .load_const => |v| {
                if (std.mem.eql(u8, b.name, name) and v.value == .string and std.mem.eql(u8, v.value.string, "@this")) n += 1;
            },
            .@"if" => |v| n += countThis(v.then, name) + countThis(v.@"else", name),
            .loop => |v| n += countThis(v.body, name),
            else => {},
        }
    }
    return n;
}

fn captures(method: []const u8, m: *const types.ANFMethod, committed: []const []const u8, what: []const u8, name: []const u8) bool {
    const end = std.mem.indexOfScalar(u8, name, '#') orelse name.len;
    if (!isTaken(committed, name[0..end])) return false;
    required_fields.setDiag(
        "IR validation: stateful method '{s}' uses '{s}' as {s} in '{s}', but an output or an injected binding has that name: values are found by name, so one could stand in for the other",
        .{ method, name, what, m.name },
    );
    return true;
}

/// F-0987: the first place, in the method or a private method it reaches, that
/// could make stack lowering take another value for a committed one, or drop it.
/// Lowering finds every value by name on one stack, and inlines private methods
/// onto it. So a committed name must be plain (a hidden caller slot is called
/// `<name>#...`, an implicit one starts with `_`), and no parameter, loop
/// variable, `if` result or load_param / load_prop may use it. A method_call
/// drops the slot its object names, so that object must be an `@this` binding.
/// A private method's own bindings may share a committed name, as the frontends'
/// `t<N>` do: lowering hides the caller's slot during the call (X-0004).
/// Returns whether it found one; the diagnostic is set then.
fn hasSlotCapture(method: *const types.ANFMethod, reached: []const *const types.ANFMethod, committed: []const []const u8) bool {
    for (committed) |n| {
        if (!isPlainName(n)) {
            required_fields.setDiag(
                "IR validation: stateful method '{s}' commits to '{s}', a name that is not a letter followed by letters, digits or underscores",
                .{ method.name, n },
            );
            return true;
        }
    }
    if (methodCaptures(method.name, method, committed)) return true;
    for (reached) |m| {
        if (methodCaptures(method.name, m, committed)) return true;
    }
    return false;
}

fn methodCaptures(method: []const u8, m: *const types.ANFMethod, committed: []const []const u8) bool {
    for (m.params) |p| {
        if (captures(method, m, committed, "a parameter", p.name)) return true;
    }
    return bodyCaptures(method, m, m.body, committed);
}

fn bodyCaptures(method: []const u8, m: *const types.ANFMethod, bindings: []const types.ANFBinding, committed: []const []const u8) bool {
    for (bindings) |b| {
        switch (b.value) {
            .loop => |v| {
                if (captures(method, m, committed, "a loop variable", v.iter_var)) return true;
                if (bodyCaptures(method, m, v.body, committed)) return true;
            },
            .@"if" => |v| {
                for (v.results) |r| {
                    if (captures(method, m, committed, "an if result", r)) return true;
                }
                if (bodyCaptures(method, m, v.then, committed)) return true;
                if (bodyCaptures(method, m, v.@"else", committed)) return true;
            },
            .load_param => |v| if (captures(method, m, committed, "a load_param name", v.name)) return true,
            .load_prop => |v| if (captures(method, m, committed, "a load_prop name", v.name)) return true,
            .method_call => |v| if (!isThisOnly(m, v.object)) {
                required_fields.setDiag(
                    "IR validation: stateful method '{s}' has a method_call in '{s}' on object '{s}', which is not bound to @this only: the call drops the value of that name",
                    .{ method, m.name, v.object },
                );
                return true;
            },
            else => {},
        }
    }
    return false;
}

fn mismatch(method: []const u8, section: []const u8, index: usize, e: Exp) Error {
    required_fields.setDiag(
        "IR validation: stateful method '{s}' does not carry the scaffolding StatefulSmartContract lowering injects: {s} binding {d} must be {s}",
        .{ method, section, index, describe(e) },
    );
    return Error.StatefulScaffoldMismatch;
}

pub fn check(alloc: std.mem.Allocator, properties: []const types.ANFProperty, methods: []const types.ANFMethod) Error!void {
    var has_mutable = false;
    var binds_outpoint = false;
    for (properties) |p| {
        if (!p.readonly) has_mutable = true;
        if (std.mem.eql(u8, p.name, TWIN_BINDING_FIELD)) binds_outpoint = true;
    }
    for (methods) |m| {
        if (!m.is_public or std.mem.eql(u8, m.name, "constructor")) continue;

        // (0) F-0987: no output the continuation cannot commit to.
        if (loopBodyOutput(m.body, false)) |kind| {
            required_fields.setDiag(
                "IR validation: stateful method '{s}' declares {s} inside a loop body: a loop body lowers into its own scope, so the state continuation never commits to that output",
                .{ m.name, kind },
            );
            return Error.StatefulScaffoldMismatch;
        }

        var in_scope: std.ArrayListUnmanaged([]const u8) = .empty;
        defer in_scope.deinit(alloc);
        for (properties) |p| try in_scope.append(alloc, p.name);
        for (m.params) |p| try in_scope.append(alloc, p.name);
        if (try uncommittedArm(alloc, m.body, &in_scope)) |hit| {
            required_fields.setDiag(
                "IR validation: stateful method '{s}' declares outputs in an if arm whose value does not commit to them: the {s} arm of '{s}' must end with the concatenation of its outputs (state outputs, then data outputs), or with empty bytes when it declares none; each name in that chain must be bound once, and be used by no property, parameter or earlier binding",
                .{ m.name, hit.arm, hit.name },
            );
            return Error.StatefulScaffoldMismatch;
        }

        var fx: Effects = .{};
        var visited: std.ArrayListUnmanaged([]const u8) = .empty;
        defer visited.deinit(alloc);
        try walkEffects(alloc, methods, m.body, &fx, &visited);
        const needs_change = fx.mutates or fx.state or fx.data;
        const needs_new_amount = (fx.mutates or fx.data) and !fx.state;
        const includes_change = includesChange(needs_change, m.sighash_type);

        // (1) the parameters, contiguous and once each.
        var req_names: [4][]const u8 = undefined;
        var req_types: [4][]const u8 = undefined;
        var nreq: usize = 0;
        if (includes_change) {
            req_names[0] = "_changePKH";
            req_types[0] = "Ripemd160";
            req_names[1] = "_changeAmount";
            req_types[1] = "bigint";
            nreq = 2;
        }
        if (needs_new_amount) {
            req_names[nreq] = "_newAmount";
            req_types[nreq] = "bigint";
            nreq += 1;
        }
        req_names[nreq] = "txPreimage";
        req_types[nreq] = "SigHashPreimage";
        nreq += 1;
        const start: ?usize = for (m.params, 0..) |p, i| {
            if (std.mem.eql(u8, p.name, req_names[0])) break i;
        } else null;
        var params_ok = start != null;
        if (start) |s| {
            for (0..nreq) |i| {
                if (s + i >= m.params.len or !std.mem.eql(u8, m.params[s + i].name, req_names[i]) or !std.mem.eql(u8, m.params[s + i].type_name, req_types[i])) params_ok = false;
                var count: usize = 0;
                for (m.params) |p| {
                    if (std.mem.eql(u8, p.name, req_names[i])) count += 1;
                }
                if (count != 1) params_ok = false;
            }
        }
        if (!params_ok) {
            var list_buf: [160]u8 = undefined;
            var w: usize = 0;
            for (0..nreq) |i| {
                const piece = std.fmt.bufPrint(list_buf[w..], "{s}{s}: {s}", .{ if (i == 0) "" else ", ", req_names[i], req_types[i] }) catch "";
                w += piece.len;
            }
            required_fields.setDiag(
                "IR validation: stateful method '{s}' must declare the auto-injected parameters ({s}) contiguously and once each, as StatefulSmartContract lowering does",
                .{ m.name, list_buf[0..w] },
            );
            return Error.StatefulScaffoldMismatch;
        }

        var builder: Builder = .{ .alloc = alloc };
        defer builder.arena.deinit(alloc);
        var pro: std.ArrayListUnmanaged(usize) = .empty;
        defer pro.deinit(alloc);
        var tail: std.ArrayListUnmanaged(usize) = .empty;
        defer tail.deinit(alloc);

        // (2) the prologue.
        try prologue(&builder, &pro, m.sighash_type orelse sighash_default, has_mutable);
        const pro_len = pro.items.len;

        // (3) the continuation's outputs, read off the method's own top-level
        // bindings after the prologue (an `if` counts once, as a state output
        // when either arm holds one, else as a data output), in order.
        const rest: []const types.ANFBinding = if (m.body.len >= pro_len) m.body[pro_len..] else &.{};
        var state_out: std.ArrayListUnmanaged(*const types.ANFBinding) = .empty;
        defer state_out.deinit(alloc);
        var data_out: std.ArrayListUnmanaged(*const types.ANFBinding) = .empty;
        defer data_out.deinit(alloc);
        for (rest) |*b| {
            switch (b.value) {
                .add_output, .add_raw_output => try state_out.append(alloc, b),
                .add_data_output => try data_out.append(alloc, b),
                .@"if" => |v| {
                    if (contains(v.then, isStateOutput) or contains(v.@"else", isStateOutput)) {
                        try state_out.append(alloc, b);
                    } else if (contains(v.then, isDataOutput) or contains(v.@"else", isDataOutput)) {
                        try data_out.append(alloc, b);
                    }
                },
                else => {},
            }
        }
        try continuation(&builder, &tail, needs_change, includes_change, state_out.items, data_out.items, binds_outpoint);

        const names = try alloc.alloc(?[]const u8, builder.arena.items.len);
        defer alloc.free(names);
        @memset(names, null);
        var matcher: Matcher = .{ .b = &builder, .names = names };

        for (pro.items, 0..) |id, i| {
            if (i >= m.body.len or !matcher.binding(id, &m.body[i])) return mismatch(m.name, "prologue", i, builder.arena.items[id]);
        }

        const offset: isize = @as(isize, @intCast(rest.len)) - @as(isize, @intCast(tail.items.len));
        for (tail.items, 0..) |id, i| {
            const idx = offset + @as(isize, @intCast(i));
            if (idx < 0 or !matcher.binding(id, &rest[@intCast(idx)])) return mismatch(m.name, "continuation", i, builder.arena.items[id]);
        }

        // (4) unique, unshadowed names for what the scaffolding binds or
        // commits to. A binding's own arms may reuse its name (an
        // output-carrying `if` is named after its arm's last binding).
        var checked: std.ArrayListUnmanaged(*const types.ANFBinding) = .empty;
        defer checked.deinit(alloc);
        try appendPreorder(alloc, &checked, m.body[0..pro_len]);
        if (offset >= 0) try appendPreorder(alloc, &checked, rest[@intCast(offset)..]);
        try checked.appendSlice(alloc, state_out.items);
        try checked.appendSlice(alloc, data_out.items);
        for (checked.items) |b| {
            var clash = countName(m.body, b.name) - countInside(b, b.name) != 1;
            for (properties) |p| {
                if (std.mem.eql(u8, p.name, b.name)) clash = true;
            }
            for (m.params) |p| {
                if (std.mem.eql(u8, p.name, b.name)) clash = true;
            }
            if (clash) {
                required_fields.setDiag(
                    "IR validation: stateful method '{s}' must bind '{s}' exactly once, under a name no property or parameter uses: the injected scaffolding binds it or the continuation commits to it",
                    .{ m.name, b.name },
                );
                return Error.StatefulScaffoldMismatch;
            }
        }

        // (5) nothing else the method lowers can take or drop those values.
        var committed: std.ArrayListUnmanaged([]const u8) = .empty;
        defer committed.deinit(alloc);
        for (checked.items) |b| try committed.append(alloc, b.name);
        try appendOutputNames(alloc, &committed, m.body, false);
        var reached: std.ArrayListUnmanaged(*const types.ANFMethod) = .empty;
        defer reached.deinit(alloc);
        try appendReached(alloc, methods, m.body, &reached);
        if (hasSlotCapture(&m, reached.items, committed.items)) return Error.StatefulScaffoldMismatch;
    }
}

// ---------------------------------------------------------------------------
// D25: the --ir check of the contract-level continuation binding
// ---------------------------------------------------------------------------

pub const BindingError = error{ ContinuationUnbound, OutOfMemory };

const UNBOUND_PREFIX = "IR validation: StatefulSmartContract continuation is not bound to its input (twin-input theft): ";

fn findValue(bindings: []const types.ANFBinding, name: []const u8) ?*const types.ANFValue {
    for (bindings) |*b| {
        if (std.mem.eql(u8, b.name, name)) return &b.value;
        switch (b.value) {
            .@"if" => |v| {
                if (findValue(v.then, name)) |x| return x;
                if (findValue(v.@"else", name)) |x| return x;
            },
            .loop => |v| if (findValue(v.body, name)) |x| return x,
            else => {},
        }
    }
    return null;
}

/// The single argument of `r` when `r` names a `call func(x)`, else null.
fn callArg(body: []const types.ANFBinding, r: ?[]const u8, func: []const u8) ?[]const u8 {
    const name = r orelse return null;
    const v = findValue(body, name) orelse return null;
    if (v.* != .call) return null;
    const c = v.call;
    if (!std.mem.eql(u8, c.func, func) or c.args.len != 1) return null;
    return c.args[0];
}

fn addOutputsBound(body: []const types.ANFBinding, bindings: []const types.ANFBinding) bool {
    for (bindings) |b| {
        switch (b.value) {
            .add_output => |ao| {
                const last: ?[]const u8 = if (ao.state_values.len > 0) ao.state_values[ao.state_values.len - 1] else null;
                const pre = callArg(body, callArg(body, last, "sha256"), "extractOutpoint");
                const v = if (pre) |p| findValue(body, p) else null;
                const ok = if (v) |x| x.* == .load_param and std.mem.eql(u8, x.load_param.name, "txPreimage") else false;
                if (!ok) return false;
            },
            .@"if" => |v| if (!addOutputsBound(body, v.then) or !addOutputsBound(body, v.@"else")) return false,
            .loop => |v| if (!addOutputsBound(body, v.body)) return false,
            else => {},
        }
    }
    return true;
}

fn isZeroHash(v: ?types.ConstValue) bool {
    const cv = v orelse return false;
    return switch (cv) {
        .string => |s| std.mem.eql(u8, s, "00" ** 32),
        else => false,
    };
}

/// D25 (`assertIrContinuationBinding`): an `--ir` program must carry the
/// binding the frontend would give it. Without the hidden `_spentOutpointHash`
/// field, a program with an auto-continuation method must commit every
/// continuation under a SIGHASH_SINGLE base, from auto-continuation methods
/// only. With the field, it must be the LAST property, mutable, `Sha256`, zero
/// at deploy, and every `add_output` must carry
/// `sha256(extractOutpoint(txPreimage))` as its last state value (the
/// auto-continuation's write is checked by `check` above). Message in the
/// required_fields diagnostic channel. Run for StatefulSmartContract programs
/// only, after every other IR rule.
pub fn checkContinuationBinding(alloc: std.mem.Allocator, properties: []const types.ANFProperty, methods: []const types.ANFMethod) BindingError!void {
    var binds = false;
    for (properties) |p| {
        if (std.mem.eql(u8, p.name, TWIN_BINDING_FIELD)) binds = true;
    }
    if (binds) {
        const field = properties[properties.len - 1];
        if (!std.mem.eql(u8, field.name, TWIN_BINDING_FIELD) or field.readonly or
            !std.mem.eql(u8, field.type_name, "Sha256") or !isZeroHash(field.initial_value))
        {
            required_fields.setDiag(UNBOUND_PREFIX ++ "'{s}' must be the last property, mutable, of type Sha256, with initial value 32 zero bytes", .{TWIN_BINDING_FIELD});
            return error.ContinuationUnbound;
        }
        for (methods) |m| {
            if (!addOutputsBound(m.body, m.body)) {
                required_fields.setDiag(UNBOUND_PREFIX ++ "method '{s}': every add_output must carry sha256(extractOutpoint(txPreimage)) as its last state value", .{m.name});
                return error.ContinuationUnbound;
            }
        }
        return;
    }
    var any_auto = false;
    for (methods) |m| {
        if (!m.is_public or std.mem.eql(u8, m.name, "constructor")) continue;
        const fx = try methodEffects(alloc, methods, m);
        if ((fx.mutates or fx.state or fx.data) and (fx.mutates or fx.data) and !fx.state) any_auto = true;
    }
    if (!any_auto) return;
    for (methods) |m| {
        if (!m.is_public or std.mem.eql(u8, m.name, "constructor")) continue;
        const fx = try methodEffects(alloc, methods, m);
        if (!(fx.mutates or fx.state or fx.data)) continue;
        const needs_new_amount = (fx.mutates or fx.data) and !fx.state;
        const single = ((m.sighash_type orelse sighash_default) & 0x1f) == 0x03;
        if (!needs_new_amount or !single) {
            required_fields.setDiag(UNBOUND_PREFIX ++ "method '{s}': a program with an auto-continuation method and no '{s}' field must commit every continuation under a SIGHASH_SINGLE base, from auto-continuation methods only", .{ m.name, TWIN_BINDING_FIELD });
            return error.ContinuationUnbound;
        }
    }
}

fn methodEffects(alloc: std.mem.Allocator, methods: []const types.ANFMethod, m: types.ANFMethod) error{OutOfMemory}!Effects {
    var fx: Effects = .{};
    var visited: std.ArrayListUnmanaged([]const u8) = .empty;
    defer visited.deinit(alloc);
    walkEffects(alloc, methods, m.body, &fx, &visited) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => unreachable,
    };
    return fx;
}
