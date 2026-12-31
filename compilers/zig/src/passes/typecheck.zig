//! Pass 3: Type Check — verifies type consistency of a parsed Runar AST.
//!
//! Direct port of `compilers/python/runar_compiler/frontend/typecheck.py`.
//!
//! Checks performed:
//!   1. Property type consistency
//!   2. Constructor param types match property types
//!   3. Method param types are valid Runar types
//!   4. Expression type inference (recursive)
//!   5. Binary operator type rules (arithmetic on bigint, comparison, etc.)
//!   6. Builtin function call validation against 60+ signatures
//!   7. Affine type tracking (Sig and SigHashPreimage used at most once)

const std = @import("std");
const types = @import("../ir/types.zig");
const anf_lower = @import("anf_lower.zig");
const continuation_rules = @import("continuation_rules.zig");
const locktime_domain = @import("locktime_domain.zig");
const builtin_arity = @import("../ir/builtin_arity.zig");

const Allocator = std.mem.Allocator;
const ContractNode = types.ContractNode;
const MethodNode = types.MethodNode;
const ConstructorNode = types.ConstructorNode;
const Expression = types.Expression;
const Statement = types.Statement;
const BinOperator = types.BinOperator;
const UnaryOperator = types.UnaryOperator;
const RunarType = types.RunarType;

const log = std.log.scoped(.typecheck);

// ============================================================================
// Public API
// ============================================================================

pub const TypeCheckResult = struct {
    contract: ContractNode,
    errors: []const []const u8,
    /// N-463: `error_locations[i]` is where `errors[i]` points in the source,
    /// when known (every surface parser records expression positions).
    /// Same length as `errors`, or empty.
    error_locations: []const ?types.SourceLocation = &.{},

    pub fn deinit(self: *const TypeCheckResult, allocator: Allocator) void {
        for (self.errors) |msg| allocator.free(msg);
        if (self.errors.len > 0) allocator.free(self.errors);
        if (self.error_locations.len > 0) allocator.free(self.error_locations);
    }
};

/// N-463: the recorded first-token position of `args[i]`, or null when the
/// parser recorded none (every surface but .runar.ts) or the lists disagree.
fn argLoc(arg_locs: []const ?types.SourceLocation, args: []const Expression, i: usize) ?types.SourceLocation {
    if (arg_locs.len != args.len or i >= arg_locs.len) return null;
    return arg_locs[i];
}

/// N-472: a bigint or boolean literal has no location in any TS parser, so an
/// error about one anchors at the statement (arguments) or prints none
/// (operands), whatever token position this tier's parser recorded for it.
fn isLocationlessLiteral(e: Expression) bool {
    return switch (e) {
        .literal_int, .literal_bool, .literal_bigint => true,
        else => false,
    };
}

/// The location of operand `e` whose parser-recorded position is `loc`:
/// none for a literal, as TS prints none (N-472).
fn operandLoc(e: Expression, loc: ?types.SourceLocation) ?types.SourceLocation {
    return if (isLocationlessLiteral(e)) null else loc;
}

/// N-321: cap on a typecheck message; mirrored in every tier.
const MAX_DIAGNOSTIC_BYTES: usize = 1024;

/// Type-check a Runar AST. Returns the same AST plus any errors.
pub fn typeCheck(allocator: Allocator, contract: ContractNode) !TypeCheckResult {
    var checker = try TypeChecker.init(allocator, contract);
    defer checker.deinit();

    checker.checkPropertyInitializers();
    checker.checkConstructor();
    for (contract.methods) |method| {
        checker.checkMethod(method);
    }
    try checkPreimageCheckedOnEveryPath(&checker, allocator, contract);
    try checkExtractorsReadCheckedPreimages(&checker, allocator, contract);

    const errors = try checker.errors.toOwnedSlice(allocator);
    const error_locations: []const ?types.SourceLocation = if (checker.error_locs.items.len == errors.len)
        try checker.error_locs.toOwnedSlice(allocator)
    else
        &.{};
    return .{ .contract = contract, .errors = errors, .error_locations = error_locations };
}

// ============================================================================
// GK-GAP-010: a public method's SigHashPreimage parameter must reach
// checkPreimage on every path
// ============================================================================

/// spec/type-system.md 4.2: a SigHashPreimage parameter of a public method is
/// checked exactly once. The affine checker refuses a second consumption; this
/// refuses none. Every field an extractor reads from an unchecked preimage is
/// chosen by the spender.
///
/// A must-analysis over the AST. A parameter counts as checked by a statement
/// list when `checkPreimage(p)` is the asserted condition of `assert(...)` (the
/// whole condition or any conjunct of its top-level `&&` chain) with `p` the
/// parameter or a local alias of it, or when it is passed to a private method
/// that itself checks that parameter on every path, at a point every execution
/// of the list reaches (R2-GK010-ASSERT: a discarded, bound, negated, `||`-ed,
/// compared or ternary-wrapped call, or one used as an `if` / ternary
/// condition or returned from a helper, checks nothing): an `if` checks it
/// only if both arms do (a missing else checks nothing), a ternary only if both
/// arms do; the right operand of `&&` / `||` and a `for` loop body check
/// nothing. A `return` ends its path: a private method checks a parameter only
/// if every `return` (and the fall-through end) is reached after the check, and
/// an arm that returns drops out of the join after its `if`. Origins are the
/// ordinals of the method's SigHashPreimage parameters among themselves (a bit
/// each, so a SigHashPreimage parameter is tracked wherever it sits in a long
/// list; a public method with more than 64 of them is refused outright rather
/// than left unchecked). A name assigned anywhere
/// in the method body (the parameter itself or a local) never stands for a
/// parameter: after `a = other` it no longer holds the parameter's value on
/// every path.
pub const PREIMAGE_NOT_CHECKED_FMT = "public method '{s}' must assert checkPreimage({s}) on every path";

const PreimageCheck = struct {
    allocator: Allocator,
    contract: ContractNode,
    /// Name -> origin bit (null = a local that shadows without aliasing).
    /// Searched from the end down to `base`, so a branch or helper body can
    /// truncate back to where it started.
    aliases: std.ArrayListUnmanaged(struct { name: []const u8, bit: ?u6 }) = .empty,
    base: usize = 0,
    memo: std.StringHashMapUnmanaged(u64) = .empty,
    in_progress: std.ArrayListUnmanaged([]const u8) = .empty,
    /// Names assigned anywhere in the body being walked.
    reassigned: std.StringHashMapUnmanaged(void) = .empty,

    fn deinit(self: *PreimageCheck) void {
        self.aliases.deinit(self.allocator);
        self.memo.deinit(self.allocator);
        self.in_progress.deinit(self.allocator);
        self.reassigned.deinit(self.allocator);
    }

    fn collectReassigned(a: Allocator, stmts: []const Statement, out: *std.StringHashMapUnmanaged(void)) Allocator.Error!void {
        for (stmts) |st| switch (st) {
            .assign => |asg| if (!asg.target_is_property and asg.index_target == null) try out.put(a, asg.target, {}),
            .if_stmt => |ifs| {
                try collectReassigned(a, ifs.then_body, out);
                if (ifs.else_body) |eb| try collectReassigned(a, eb, out);
            },
            .for_stmt => |f| try collectReassigned(a, f.body, out),
            else => {},
        };
    }

    /// Swap in the reassigned set of `body`; returns the previous set.
    fn enterBody(self: *PreimageCheck, body: []const Statement) Allocator.Error!std.StringHashMapUnmanaged(void) {
        var fresh: std.StringHashMapUnmanaged(void) = .empty;
        try collectReassigned(self.allocator, body, &fresh);
        const outer = self.reassigned;
        self.reassigned = fresh;
        return outer;
    }

    fn leaveBody(self: *PreimageCheck, outer: std.StringHashMapUnmanaged(void)) void {
        self.reassigned.deinit(self.allocator);
        self.reassigned = outer;
    }

    fn resolve(self: *PreimageCheck, e: Expression) ?u6 {
        const name = switch (e) {
            .identifier => |n| n,
            else => return null,
        };
        if (self.reassigned.contains(name)) return null;
        var i = self.aliases.items.len;
        while (i > self.base) {
            i -= 1;
            const a = self.aliases.items[i];
            if (std.mem.eql(u8, a.name, name)) return a.bit;
        }
        return null;
    }

    fn privateMethod(self: *PreimageCheck, name: []const u8) ?MethodNode {
        for (self.contract.methods) |m| {
            if (!m.is_public and std.mem.eql(u8, m.name, name)) return m;
        }
        return null;
    }

    fn bitOf(i: usize) u64 {
        return @as(u64, 1) << @as(u6, @intCast(i));
    }

    /// The origin bit of `params[i]`: its ordinal among the SigHashPreimage
    /// parameters, or null for any other type (or past the 64th).
    fn preimageOrdinal(params: []const types.ParamNode, i: usize) ?u6 {
        if (params[i].type_info != .sig_hash_preimage) return null;
        var k: usize = 0;
        for (params[0..i]) |q| {
            if (q.type_info == .sig_hash_preimage) k += 1;
        }
        return if (k < 64) @intCast(k) else null;
    }

    fn pushParams(self: *PreimageCheck, m: MethodNode) Allocator.Error!void {
        for (m.params, 0..) |p, i| {
            try self.aliases.append(self.allocator, .{ .name = p.name, .bit = preimageOrdinal(m.params, i) });
        }
    }

    fn mustParams(self: *PreimageCheck, m: MethodNode) Allocator.Error!u64 {
        if (self.memo.get(m.name)) |r| return r;
        for (self.in_progress.items) |n| if (std.mem.eql(u8, n, m.name)) return 0;
        try self.in_progress.append(self.allocator, m.name);
        defer _ = self.in_progress.pop();
        const saved_len = self.aliases.items.len;
        const saved_base = self.base;
        self.base = saved_len;
        defer {
            self.aliases.shrinkRetainingCapacity(saved_len);
            self.base = saved_base;
        }
        try self.pushParams(m);
        const outer = try self.enterBody(m.body);
        defer self.leaveBody(outer);
        const done = try self.walkMethod(m.body);
        try self.memo.put(self.allocator, m.name, done);
        return done;
    }

    /// Intersects the checked sets of every `return` and of the fall-through
    /// end of a method body.
    fn walkMethod(self: *PreimageCheck, body: []const Statement) Allocator.Error!u64 {
        var exits: u64 = std.math.maxInt(u64);
        if (try self.walk(body, 0, &exits)) |fall| exits &= fall;
        return exits;
    }

    /// `builtin` is false for `this.name(...)`: a contract method that happens
    /// to be called `checkPreimage` is not the built-in and checks nothing by
    /// its name.
    fn callMust(self: *PreimageCheck, name: []const u8, args: []const Expression, builtin: bool) Allocator.Error!u64 {
        var out: u64 = 0;
        for (args) |a| out |= try self.exprMust(a);
        // R2-GK010-ASSERT: the call alone checks nothing; only an asserted
        // conjunct does (assertedMust).
        if (builtin and std.mem.eql(u8, name, "checkPreimage")) return out;
        if (builtin and std.mem.eql(u8, name, "assert")) {
            if (args.len > 0) out |= self.assertedMust(args[0]);
            return out;
        }
        if (self.privateMethod(name)) |target| {
            const consumed = try self.mustParams(target);
            for (args, 0..) |a, i| {
                if (i >= target.params.len) break;
                const k = preimageOrdinal(target.params, i) orelse continue;
                if (consumed & bitOf(k) == 0) continue;
                if (self.resolve(a)) |b| out |= bitOf(b);
            }
        }
        return out;
    }

    /// The parameters an asserted condition checks: each conjunct of its
    /// top-level `&&` chain that is a direct `checkPreimage(p)` call.
    fn assertedMust(self: *PreimageCheck, cond: Expression) u64 {
        return switch (cond) {
            .binary_op => |b| if (b.op == .and_op) self.assertedMust(b.left) | self.assertedMust(b.right) else 0,
            .call => |c| blk: {
                if (!std.mem.eql(u8, c.callee, "checkPreimage") or c.args.len == 0) break :blk 0;
                break :blk if (self.resolve(c.args[0])) |b| bitOf(b) else 0;
            },
            else => 0,
        };
    }

    fn exprMust(self: *PreimageCheck, e: Expression) Allocator.Error!u64 {
        return switch (e) {
            .call => |c| try self.callMust(c.callee, c.args, true),
            .method_call => |mc| try self.callMust(mc.method, mc.args, false),
            .binary_op => |b| if (b.op == .and_op or b.op == .or_op)
                try self.exprMust(b.left)
            else
                (try self.exprMust(b.left)) | (try self.exprMust(b.right)),
            .ternary => |t| (try self.exprMust(t.condition)) |
                ((try self.exprMust(t.then_expr)) & (try self.exprMust(t.else_expr))),
            .unary_op => |u| try self.exprMust(u.operand),
            .index_access => |ia| (try self.exprMust(ia.object)) | (try self.exprMust(ia.index)),
            .array_literal => |els| blk: {
                var out: u64 = 0;
                for (els) |el| out |= try self.exprMust(el);
                break :blk out;
            },
            else => 0,
        };
    }

    fn declare(self: *PreimageCheck, name: []const u8, value: ?Expression) Allocator.Error!void {
        const bit: ?u6 = if (value) |v| self.resolve(v) else null;
        try self.aliases.append(self.allocator, .{ .name = name, .bit = bit });
    }

    /// The parameters checked at the end of `stmts`, or null when every path
    /// through `stmts` returns first. Each `return` intersects its own checked
    /// set into `exits`.
    fn walk(self: *PreimageCheck, stmts: []const Statement, done_in: u64, exits: *u64) Allocator.Error!?u64 {
        var done = done_in;
        for (stmts) |st| {
            switch (st) {
                .const_decl => |d| {
                    done |= try self.exprMust(d.value);
                    try self.declare(d.name, d.value);
                },
                .let_decl => |d| {
                    if (d.value) |v| done |= try self.exprMust(v);
                    try self.declare(d.name, d.value);
                },
                .assign => |a| done |= try self.exprMust(a.value),
                .expr_stmt => |es| done |= try self.exprMust(es.expr),
                .assert_stmt => |ast| done |= (try self.exprMust(ast.condition)) | self.assertedMust(ast.condition),
                .return_stmt => |r| {
                    if (r.value) |v| done |= try self.exprMust(v);
                    exits.* &= done;
                    return null;
                },
                .if_stmt => |ifs| {
                    done |= try self.exprMust(ifs.condition);
                    const len = self.aliases.items.len;
                    const then_done = try self.walk(ifs.then_body, done, exits);
                    self.aliases.shrinkRetainingCapacity(len);
                    const else_done: ?u64 = if (ifs.else_body) |eb| try self.walk(eb, done, exits) else done;
                    self.aliases.shrinkRetainingCapacity(len);
                    if (then_done == null and else_done == null) return null;
                    done = if (then_done == null) else_done.? else if (else_done == null) then_done.? else then_done.? & else_done.?;
                },
                .for_stmt => |f| {
                    // The body checks nothing for the code after the loop, but
                    // a `return` inside it still ends a path.
                    const len = self.aliases.items.len;
                    _ = try self.walk(f.body, done, exits);
                    self.aliases.shrinkRetainingCapacity(len);
                },
            }
        }
        return done;
    }
};

fn checkPreimageCheckedOnEveryPath(checker: *TypeChecker, allocator: Allocator, contract: ContractNode) !void {
    var pc: PreimageCheck = .{ .allocator = allocator, .contract = contract };
    defer pc.deinit();
    for (contract.methods) |m| {
        if (!m.is_public) continue;
        var any = false;
        for (m.params) |p| any = any or p.type_info == .sig_hash_preimage;
        if (!any) continue;
        pc.aliases.clearRetainingCapacity();
        pc.base = 0;
        try pc.pushParams(m);
        const outer = try pc.enterBody(m.body);
        defer pc.leaveBody(outer);
        const done = try pc.walkMethod(m.body);
        for (m.params, 0..) |p, i| {
            if (p.type_info != .sig_hash_preimage) continue;
            if (PreimageCheck.preimageOrdinal(m.params, i)) |k| {
                if (done & PreimageCheck.bitOf(k) != 0) continue;
            }
            checker.addErrorAt(m.source_loc, PREIMAGE_NOT_CHECKED_FMT, .{ m.name, p.name });
        }
    }
}

// ============================================================================
// D14: a preimage extractor reads only a CHECKED preimage
// ============================================================================

/// The builtins that read a field out of a sighash preimage (argument 1).
pub const PREIMAGE_EXTRACTORS = [_][]const u8{
    "extractVersion",    "extractHashPrevouts", "extractHashSequence", "extractOutpoint",
    "extractInputIndex", "extractScriptCode",   "extractAmount",       "extractSequence",
    "extractOutputHash", "extractOutputs",      "extractLocktime",     "extractSigHashType",
};

/// The diagnostic every tier shares; the argument is the extractor or private method.
pub const UNCHECKED_PREIMAGE_ARG_FMT = "{s}() needs a checked SigHashPreimage: its argument must be a SigHashPreimage parameter " ++
    "(one a public method must assert with checkPreimage()) or the implicit txPreimage of a " ++
    "StatefulSmartContract; any other value is not bound to the spending transaction, so every " ++
    "field an extractor reads from it is unverified";

fn isPreimageExtractor(name: []const u8) bool {
    for (PREIMAGE_EXTRACTORS) |e| if (std.mem.eql(u8, e, name)) return true;
    return false;
}

const NameSet = std.StringHashMapUnmanaged(void);

/// D14 (spec/type-system.md 4.3): a provenance rule on top of GK-GAP-010 (the
/// subtype rules let any ByteString stand where a SigHashPreimage is
/// expected, so typing the extractor's parameter proves nothing). Inside a
/// method a "checked preimage" is a SigHashPreimage parameter of that method
/// (a public method's is asserted on every path by
/// checkPreimageCheckedOnEveryPath; a private method's is covered by the
/// call-site rule), a local declared from one (GK-010's alias rule), or, in a
/// StatefulSmartContract, the implicit txPreimage (`this.txPreimage` /
/// `ctx.txPreimage`). A name assigned anywhere in the method never counts,
/// and nothing in a constructor does. Every extractor's argument, and every
/// argument passed to a private method's SigHashPreimage parameter, must be a
/// checked preimage.
const ExtractorCheck = struct {
    checker: *TypeChecker,
    allocator: Allocator,
    contract: ContractNode,
    method: MethodNode,
    implicit: bool,
    reassigned: NameSet = .empty,

    fn privateMethod(self: *ExtractorCheck, name: []const u8) ?MethodNode {
        for (self.contract.methods) |m| {
            if (!m.is_public and std.mem.eql(u8, m.name, name)) return m;
        }
        return null;
    }

    /// The implicit preimage only where no parameter of this method takes its
    /// name (reserved-name rules refuse one; never rely on that alone).
    fn isOwnParam(self: *ExtractorCheck, name: []const u8) bool {
        for (self.method.params) |p| if (std.mem.eql(u8, p.name, name)) return true;
        return false;
    }

    fn isCtxParam(self: *ExtractorCheck, name: []const u8) bool {
        for (self.method.params) |p| {
            if (std.mem.eql(u8, p.name, name) and std.mem.eql(u8, p.type_name, "StatefulContext")) return true;
        }
        return false;
    }

    fn isChecked(self: *ExtractorCheck, e: Expression, checked: *const NameSet) bool {
        return switch (e) {
            .identifier => |n| checked.contains(n) and !self.reassigned.contains(n),
            .property_access => |pa| self.implicit and !self.isOwnParam("txPreimage") and std.mem.eql(u8, pa.property, "txPreimage") and
                (std.mem.eql(u8, pa.object, "this") or self.isCtxParam(pa.object)),
            else => false,
        };
    }

    fn report(self: *ExtractorCheck, name: []const u8) void {
        self.checker.addErrorAt(self.method.source_loc, UNCHECKED_PREIMAGE_ARG_FMT, .{name});
    }

    fn checkPrivateCall(self: *ExtractorCheck, name: []const u8, args: []const Expression, checked: *const NameSet) void {
        const target = self.privateMethod(name) orelse return;
        for (target.params, 0..) |p, i| {
            if (p.type_info != .sig_hash_preimage) continue;
            if (i >= args.len or !self.isChecked(args[i], checked)) {
                self.report(target.name);
                return;
            }
        }
    }

    fn visitExpr(self: *ExtractorCheck, e: Expression, checked: *const NameSet) void {
        switch (e) {
            .call => |c| {
                if (isPreimageExtractor(c.callee)) {
                    if (c.args.len == 0 or !self.isChecked(c.args[0], checked)) self.report(c.callee);
                } else {
                    self.checkPrivateCall(c.callee, c.args, checked);
                }
                for (c.args) |a| self.visitExpr(a, checked);
            },
            .method_call => |mc| {
                self.checkPrivateCall(mc.method, mc.args, checked);
                for (mc.args) |a| self.visitExpr(a, checked);
            },
            .binary_op => |b| {
                self.visitExpr(b.left, checked);
                self.visitExpr(b.right, checked);
            },
            .unary_op => |u| self.visitExpr(u.operand, checked),
            .increment => |inc| self.visitExpr(inc.operand, checked),
            .decrement => |dec| self.visitExpr(dec.operand, checked),
            .ternary => |t| {
                self.visitExpr(t.condition, checked);
                self.visitExpr(t.then_expr, checked);
                self.visitExpr(t.else_expr, checked);
            },
            .index_access => |ia| {
                self.visitExpr(ia.object, checked);
                self.visitExpr(ia.index, checked);
            },
            .array_literal => |els| for (els) |el| self.visitExpr(el, checked),
            else => {},
        }
    }

    fn declare(self: *ExtractorCheck, checked: *NameSet, name: []const u8, value: ?Expression) Allocator.Error!void {
        const ok = if (value) |v| self.isChecked(v, checked) else false;
        if (ok and !self.reassigned.contains(name)) {
            try checked.put(self.allocator, name, {});
        } else {
            _ = checked.remove(name);
        }
    }

    fn visitStmts(self: *ExtractorCheck, stmts: []const Statement, checked_in: *const NameSet) Allocator.Error!void {
        var checked = try checked_in.clone(self.allocator);
        defer checked.deinit(self.allocator);
        for (stmts) |st| {
            switch (st) {
                .const_decl => |d| {
                    self.visitExpr(d.value, &checked);
                    try self.declare(&checked, d.name, d.value);
                },
                .let_decl => |d| {
                    if (d.value) |v| self.visitExpr(v, &checked);
                    try self.declare(&checked, d.name, d.value);
                },
                .assign => |a| self.visitExpr(a.value, &checked),
                .expr_stmt => |es| self.visitExpr(es.expr, &checked),
                .assert_stmt => |as| self.visitExpr(as.condition, &checked),
                .return_stmt => |r| if (r.value) |v| self.visitExpr(v, &checked),
                .if_stmt => |ifs| {
                    self.visitExpr(ifs.condition, &checked);
                    try self.visitStmts(ifs.then_body, &checked);
                    if (ifs.else_body) |eb| try self.visitStmts(eb, &checked);
                },
                .for_stmt => |f| {
                    var loop = try checked.clone(self.allocator);
                    defer loop.deinit(self.allocator);
                    _ = loop.remove(f.var_name);
                    if (f.update) |u| try self.visitStmts(&.{u.*}, &loop);
                    try self.visitStmts(f.body, &loop);
                },
            }
        }
    }
};

fn checkExtractorsReadCheckedPreimages(checker: *TypeChecker, allocator: Allocator, contract: ContractNode) !void {
    var implicit = contract.parent_class == .stateful_smart_contract;
    for (contract.properties) |p| {
        if (std.mem.eql(u8, p.name, "txPreimage")) implicit = false;
    }
    for (contract.methods) |m| {
        var ec: ExtractorCheck = .{ .checker = checker, .allocator = allocator, .contract = contract, .method = m, .implicit = implicit };
        defer ec.reassigned.deinit(allocator);
        try PreimageCheck.collectReassigned(allocator, m.body, &ec.reassigned);
        var initial: NameSet = .empty;
        defer initial.deinit(allocator);
        for (m.params) |p| {
            if (p.type_info == .sig_hash_preimage) try initial.put(allocator, p.name, {});
        }
        try ec.visitStmts(m.body, &initial);
    }
}

// ============================================================================
// Built-in function signatures
// ============================================================================

const FuncSig = struct {
    params: []const RunarType,
    return_type: RunarType,
};

/// Compile-time helper to build a FuncSig from type arrays.
fn sig(comptime params: []const RunarType, comptime ret: RunarType) FuncSig {
    return .{ .params = params, .return_type = ret };
}

/// Names that are legal without being a local, a builtin or a property: the
/// `SigHash` namespace object and the three secp256k1 constants from
/// runar-lang. Every frontend hands them to the typechecker as bare
/// identifiers. They used to be carried by the `.unknown` fall-through; once
/// that fall-through raises they have to be listed, exactly as the TS
/// reference tier lists them in KNOWN_GLOBALS.
const known_globals = std.StaticStringMap(RunarType).initComptime(.{
    .{ "SigHash", .unknown },
    .{ "EC_P", .bigint },
    .{ "EC_N", .bigint },
    .{ "EC_G", .point },
});

const builtin_functions = std.StaticStringMap(FuncSig).initComptime(.{
    // Hash functions
    .{ "sha256", sig(&.{.byte_string}, .sha256) },
    .{ "ripemd160", sig(&.{.byte_string}, .ripemd160) },
    .{ "hash160", sig(&.{.byte_string}, .ripemd160) },
    .{ "hash256", sig(&.{.byte_string}, .sha256) },
    // Signature verification
    .{ "checkSig", sig(&.{ .sig, .pub_key }, .boolean) },
    .{ "checkMultiSig", sig(&.{}, .boolean) }, // variadic, special-cased
    .{ "checkPreimage", sig(&.{.sig_hash_preimage}, .boolean) },
    // Assertion
    .{ "assert", sig(&.{.boolean}, .void) }, // special-cased: 1-2 args
    // Byte operations
    .{ "len", sig(&.{.byte_string}, .bigint) },
    .{ "cat", sig(&.{ .byte_string, .byte_string }, .byte_string) },
    .{ "substr", sig(&.{ .byte_string, .bigint, .bigint }, .byte_string) },
    .{ "num2bin", sig(&.{ .bigint, .bigint }, .byte_string) },
    .{ "bin2num", sig(&.{.byte_string}, .bigint) },
    .{ "reverseBytes", sig(&.{.byte_string}, .byte_string) },
    .{ "left", sig(&.{ .byte_string, .bigint }, .byte_string) },
    .{ "right", sig(&.{ .byte_string, .bigint }, .byte_string) },
    .{ "split", sig(&.{ .byte_string, .bigint }, .byte_string) },
    .{ "int2str", sig(&.{ .bigint, .bigint }, .byte_string) },
    .{ "toByteString", sig(&.{.byte_string}, .byte_string) },
    // Rabin / WOTS / SLH-DSA
    .{ "verifyRabinSig", sig(&.{ .byte_string, .rabin_sig, .byte_string, .rabin_pub_key }, .boolean) },
    .{ "verifyWOTS", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifyWOTSPlus", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifySLHDSA_SHA2_128s", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifySLHDSA_SHA2_128f", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifySLHDSA_SHA2_192s", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifySLHDSA_SHA2_192f", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifySLHDSA_SHA2_256s", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    .{ "verifySLHDSA_SHA2_256f", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    // EC operations
    .{ "ecAdd", sig(&.{ .point, .point }, .point) },
    .{ "ecMul", sig(&.{ .point, .bigint }, .point) },
    .{ "ecMulGen", sig(&.{.bigint}, .point) },
    .{ "ecNegate", sig(&.{.point}, .point) },
    .{ "ecOnCurve", sig(&.{.point}, .boolean) },
    .{ "ecModReduce", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "ecEncodeCompressed", sig(&.{.point}, .byte_string) },
    .{ "ecMakePoint", sig(&.{ .bigint, .bigint }, .point) },
    .{ "ecPointX", sig(&.{.point}, .bigint) },
    .{ "ecPointY", sig(&.{.point}, .bigint) },
    // P-256 (secp256r1)
    .{ "p256Add", sig(&.{ .p256_point, .p256_point }, .p256_point) },
    .{ "p256Mul", sig(&.{ .p256_point, .bigint }, .p256_point) },
    .{ "p256MulGen", sig(&.{.bigint}, .p256_point) },
    .{ "p256Negate", sig(&.{.p256_point}, .p256_point) },
    .{ "p256OnCurve", sig(&.{.p256_point}, .boolean) },
    .{ "p256EncodeCompressed", sig(&.{.p256_point}, .byte_string) },
    .{ "verifyECDSA_P256", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    // P-384 (secp384r1)
    .{ "p384Add", sig(&.{ .p384_point, .p384_point }, .p384_point) },
    .{ "p384Mul", sig(&.{ .p384_point, .bigint }, .p384_point) },
    .{ "p384MulGen", sig(&.{.bigint}, .p384_point) },
    .{ "p384Negate", sig(&.{.p384_point}, .p384_point) },
    .{ "p384OnCurve", sig(&.{.p384_point}, .boolean) },
    .{ "p384EncodeCompressed", sig(&.{.p384_point}, .byte_string) },
    .{ "verifyECDSA_P384", sig(&.{ .byte_string, .byte_string, .byte_string }, .boolean) },
    // SHA-256 / Blake3 compression
    .{ "sha256Compress", sig(&.{ .byte_string, .byte_string }, .byte_string) },
    .{ "sha256Finalize", sig(&.{ .byte_string, .byte_string, .bigint }, .byte_string) },
    .{ "blake3Compress", sig(&.{ .byte_string, .byte_string }, .byte_string) },
    .{ "blake3Hash", sig(&.{.byte_string}, .byte_string) },
    // Baby Bear field arithmetic
    .{ "bbFieldAdd", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "bbFieldSub", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "bbFieldMul", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "bbFieldInv", sig(&.{.bigint}, .bigint) },
    // Baby Bear quartic extension field arithmetic
    .{ "bbExt4Mul0", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Mul1", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Mul2", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Mul3", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Inv0", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Inv1", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Inv2", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "bbExt4Inv3", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    // KoalaBear field arithmetic (p = 2130706433)
    .{ "kbFieldAdd", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "kbFieldSub", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "kbFieldMul", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "kbFieldInv", sig(&.{.bigint}, .bigint) },
    // KoalaBear quartic extension field (W = 3)
    .{ "kbExt4Mul0", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Mul1", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Mul2", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Mul3", sig(&.{ .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Inv0", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Inv1", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Inv2", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    .{ "kbExt4Inv3", sig(&.{ .bigint, .bigint, .bigint, .bigint }, .bigint) },
    // BN254 field arithmetic
    .{ "bn254FieldAdd", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "bn254FieldSub", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "bn254FieldMul", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "bn254FieldInv", sig(&.{.bigint}, .bigint) },
    .{ "bn254FieldNeg", sig(&.{.bigint}, .bigint) },
    // BN254 G1 curve operations
    .{ "bn254G1Add", sig(&.{ .point, .point }, .point) },
    .{ "bn254G1ScalarMul", sig(&.{ .point, .bigint }, .point) },
    .{ "bn254G1Negate", sig(&.{.point}, .point) },
    .{ "bn254G1OnCurve", sig(&.{.point}, .boolean) },
    // Merkle proof verification
    .{ "merkleRootSha256", sig(&.{ .byte_string, .byte_string, .bigint, .bigint }, .byte_string) },
    .{ "merkleRootHash256", sig(&.{ .byte_string, .byte_string, .bigint, .bigint }, .byte_string) },
    // Math
    .{ "abs", sig(&.{.bigint}, .bigint) },
    .{ "min", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "max", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "within", sig(&.{ .bigint, .bigint, .bigint }, .boolean) },
    .{ "safediv", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "safemod", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "clamp", sig(&.{ .bigint, .bigint, .bigint }, .bigint) },
    .{ "sign", sig(&.{.bigint}, .bigint) },
    .{ "pow", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "mulDiv", sig(&.{ .bigint, .bigint, .bigint }, .bigint) },
    .{ "percentOf", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "sqrt", sig(&.{.bigint}, .bigint) },
    .{ "gcd", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "divmod", sig(&.{ .bigint, .bigint }, .bigint) },
    .{ "log2", sig(&.{.bigint}, .bigint) },
    .{ "bool", sig(&.{.bigint}, .boolean) },
    // Exit / pack / unpack
    .{ "exit", sig(&.{.boolean}, .void) },
    .{ "pack", sig(&.{.bigint}, .byte_string) },
    .{ "unpack", sig(&.{.byte_string}, .bigint) },
    // SigHashPreimage extractors
    .{ "extractVersion", sig(&.{.sig_hash_preimage}, .bigint) },
    .{ "extractHashPrevouts", sig(&.{.sig_hash_preimage}, .sha256) },
    .{ "extractHashSequence", sig(&.{.sig_hash_preimage}, .sha256) },
    .{ "extractOutpoint", sig(&.{.sig_hash_preimage}, .byte_string) },
    .{ "extractInputIndex", sig(&.{.sig_hash_preimage}, .bigint) },
    .{ "extractScriptCode", sig(&.{.sig_hash_preimage}, .byte_string) },
    .{ "extractAmount", sig(&.{.sig_hash_preimage}, .bigint) },
    .{ "extractSequence", sig(&.{.sig_hash_preimage}, .bigint) },
    .{ "extractOutputHash", sig(&.{.sig_hash_preimage}, .sha256) },
    .{ "extractOutputs", sig(&.{.sig_hash_preimage}, .sha256) },
    .{ "extractLocktime", sig(&.{.sig_hash_preimage}, .bigint) },
    .{ "extractSigHashType", sig(&.{.sig_hash_preimage}, .bigint) },
    .{ "buildChangeOutput", sig(&.{ .byte_string, .bigint }, .byte_string) },
    // Intent sub-covenant intrinsics (BSVM Phase 13). Witness-bridge wrappers
    // that compile down to standard primitives + auto-injected method params.
    // See docs/cross-covenant-pattern.md.
    //
    // First arg of extractPrevOutputScript / requireOutputP2PKH MUST be an
    // integer literal — enforced as a special case in checkCallArgs.
    .{ "extractPrevOutputScript", sig(&.{ .bigint, .byte_string }, .byte_string) },
    .{ "requireOutputP2PKH", sig(&.{ .bigint, .byte_string, .bigint }, .void) },
    .{ "currentBlockHeight", sig(&.{}, .bigint) },
    // F-024 (R14): read-only view of the auto-injected `_newAmount` — the
    // satoshis of the default single-output state continuation.
    .{ "continuationAmount", sig(&.{}, .bigint) },
});

/// F-024 (R14): the one diagnostic every tier emits for a write to
/// continuationAmount(). Also raised by `parse_ts.zig` for an assignment,
/// because this tier's `Assign` node carries a name, not an expression target.
pub const CONTINUATION_AMOUNT_READ_ONLY = "continuationAmount() is read-only and cannot be assigned";

/// True when `e` is a call to `continuationAmount()`.
pub fn isContinuationAmountCall(e: types.Expression) bool {
    return switch (e) {
        .call => |c| std.mem.eql(u8, c.callee, "continuationAmount"),
        else => false,
    };
}

/// F-0030: the one diagnostic every tier emits for a write to a bare
/// identifier that names a contract property and no local or parameter.
pub const BARE_PROPERTY_WRITE_FMT = "Assignment to undeclared variable '{s}': it is a contract property, not a local variable or parameter. Write the property with its qualified name (this.{s}).";

// ============================================================================
// Subtyping
// ============================================================================

/// ByteString-family types: all are subtypes of ByteString.
///
/// N-076: this is the SINGLE source of truth for "is a value of this type a
/// byte string or a script number?", and `anf_lower.zig` consults it rather
/// than keeping a second copy. The copy it replaces carried `.rabin_sig` and
/// `.rabin_pub_key`, which `isBigintFamily` right below files as NUMBERS -- so
/// `===` on a Rabin value emitted OP_EQUAL and, far worse, `+` on one emitted
/// OP_CAT where the source said addition.
pub fn isByteFamily(t: RunarType) bool {
    return switch (t) {
        .byte_string, .pub_key, .sig, .sha256, .ripemd160, .addr, .sig_hash_preimage, .point,
        .p256_point, .p384_point => true,
        else => false,
    };
}

/// The return type of the builtin `name`.
pub fn builtinReturnType(name: []const u8) ?RunarType {
    return if (builtin_functions.get(name)) |s| s.return_type else null;
}

/// Does the builtin `name` return a ByteString-family value?
///
/// N-347: `anf_lower.zig` answers "is `f(x)` a byte string?" from this, i.e.
/// from the return type column of `builtin_functions`, instead of keeping its
/// own hand-written list. That list drifted twice (N-054, N-345) and was still
/// missing merkleRootSha256 / merkleRootHash256 / bn254G1Add / bn254G1Negate /
/// bn254G1ScalarMul, so `f(a) === f(b)` on them compiled to OP_NUMEQUAL.
pub fn builtinReturnsBytes(name: []const u8) bool {
    const func_sig = builtin_functions.get(name) orelse return false;
    return isByteFamily(func_sig.return_type);
}

/// BigInt-family types: all are subtypes of bigint.
///
/// `pub` for the same reason as `isByteFamily` above: expand_fixed_arrays.zig
/// needs the question answered (N-133) and must not keep a second copy.
pub fn isBigintFamily(t: RunarType) bool {
    return switch (t) {
        .bigint, .rabin_sig, .rabin_pub_key => true,
        else => false,
    };
}

/// Returns true if `actual` is a subtype of `expected`.
/// ByteString-family types are bidirectionally compatible (ByteString, PubKey, Sig, etc.).
/// Bigint-family types are bidirectionally compatible (bigint, RabinSig, RabinPubKey).
fn isSubtype(actual: RunarType, expected: RunarType) bool {
    if (actual == expected) return true;
    if (actual == .unknown) return true;
    if (expected == .unknown) return true;
    // ByteString subtypes (bidirectional)
    if (expected == .byte_string and isByteFamily(actual)) return true;
    if (actual == .byte_string and isByteFamily(expected)) return true;
    // Both in ByteString family -> compatible (e.g. Addr and Ripemd160, Sig and ByteString)
    if (isByteFamily(actual) and isByteFamily(expected)) return true;
    // Bigint subtypes (bidirectional)
    if (expected == .bigint and isBigintFamily(actual)) return true;
    if (actual == .bigint and isBigintFamily(expected)) return true;
    // Both in bigint family -> compatible
    if (isBigintFamily(actual) and isBigintFamily(expected)) return true;
    // Arrays compare element by element, as the TS reference does.
    if (actual.elementOf()) |a| {
        if (expected.elementOf()) |e| return isSubtype(a, e);
        // This tier types a FixedArray without its element.
        return expected == .fixed_array;
    }
    if (actual == .fixed_array and expected.elementOf() != null) return true;
    return false;
}

// ============================================================================
// Type environment (scoped symbol table)
// ============================================================================

/// A pass types the locals assigned so far, so only a copy that comes before
/// the assignment costs another. The cap keeps checking linear in source size.
const MAX_TYPING_PASSES = 16;

const TypeEnv = struct {
    scopes: std.ArrayListUnmanaged(Scope) = .empty,
    /// Per scope: the empty-array declarations, by their ordinal in the body.
    ordinals: std.ArrayListUnmanaged(Ordinals) = .empty,
    next_ordinal: usize = 0,
    /// The type a later assignment gave each ordinal.
    learned: std.AutoHashMapUnmanaged(usize, RunarType) = .empty,
    allocator: Allocator,

    const Scope = std.StringHashMapUnmanaged(RunarType);
    const Ordinals = std.StringHashMapUnmanaged(usize);

    fn init(allocator: Allocator) !TypeEnv {
        var env = TypeEnv{ .allocator = allocator };
        try env.pushScope();
        return env;
    }

    fn deinit(self: *TypeEnv) void {
        for (self.scopes.items) |*scope| scope.deinit(self.allocator);
        self.scopes.deinit(self.allocator);
        for (self.ordinals.items) |*o| o.deinit(self.allocator);
        self.ordinals.deinit(self.allocator);
        self.learned.deinit(self.allocator);
    }

    fn pushScope(self: *TypeEnv) !void {
        try self.ordinals.append(self.allocator, .empty);
        errdefer self.ordinals.items.len -= 1;
        try self.scopes.append(self.allocator, .empty);
    }

    fn popScope(self: *TypeEnv) void {
        if (self.scopes.items.len > 0) {
            var scope = self.scopes.items[self.scopes.items.len - 1];
            self.scopes.items.len -= 1;
            scope.deinit(self.allocator);
            var ordinals = self.ordinals.items[self.ordinals.items.len - 1];
            self.ordinals.items.len -= 1;
            ordinals.deinit(self.allocator);
        }
    }

    fn define(self: *TypeEnv, name: []const u8, typ: RunarType) void {
        const len = self.scopes.items.len;
        if (len == 0) return;
        self.scopes.items[len - 1].put(self.allocator, name, typ) catch {};
        _ = self.ordinals.items[len - 1].remove(name);
    }

    /// A declaration with no annotation. An empty array takes the type an
    /// earlier pass saw assigned to it. Every declaration takes an ordinal, so
    /// that what one initializer types as does not renumber the others.
    fn declare(self: *TypeEnv, name: []const u8, init_type: RunarType) void {
        const ordinal = self.next_ordinal;
        self.next_ordinal += 1;
        if (init_type != RunarType.arrayOf(.unknown)) {
            self.define(name, init_type);
            return;
        }
        self.define(name, self.learned.get(ordinal) orelse init_type);
        const len = self.scopes.items.len;
        if (len == 0) return;
        self.ordinals.items[len - 1].put(self.allocator, name, ordinal) catch {};
    }

    fn lookup(self: *const TypeEnv, name: []const u8) ?RunarType {
        var i = self.scopes.items.len;
        while (i > 0) {
            i -= 1;
            if (self.scopes.items[i].get(name)) |t| return t;
        }
        return null;
    }

    /// Retype `name` in the scope that binds it.
    fn update(self: *TypeEnv, name: []const u8, typ: RunarType) void {
        const i = self.scopeIndexOf(name) orelse return;
        self.scopes.items[i].put(self.allocator, name, typ) catch {};
        if (self.ordinals.items[i].get(name)) |ordinal| {
            self.learned.put(self.allocator, ordinal, typ) catch {};
        }
    }

    /// Index of the innermost scope binding `name`, or null if none does.
    fn scopeIndexOf(self: *const TypeEnv, name: []const u8) ?usize {
        var i = self.scopes.items.len;
        while (i > 0) {
            i -= 1;
            if (self.scopes.items[i].contains(name)) return i;
        }
        return null;
    }
};

/// F-110: whether a for-statement may execute its body two or more times.
/// Mirrors the trip count `lowerForStatement` (anf_lower) unrolls; a shape it
/// cannot resolve is refused elsewhere and is treated as repeating here.
fn loopMayRunTwice(f: types.ForStmt) bool {
    if (!f.bound_is_const or !f.init_is_const) return true;
    const start: i128 = f.init_value;
    const bound: i128 = f.bound;
    const base: i128 = if (f.descending) start - bound else bound - start;
    const count: i128 = if (f.inclusive) base + 1 else base;
    return count >= 2;
}

// ============================================================================
// Affine types
// ============================================================================

fn isAffineType(t: RunarType) bool {
    return t == .sig or t == .sig_hash_preimage;
}

/// Functions that consume affine values, mapped to the parameter indices that get consumed.
/// N-109 / N-288: what a contract method consumes when it is called (it is
/// inlined): the indices of its affine parameters, and the `prop:<name>`
/// origin keys of the affine properties it consumes. Both slices, and every
/// key string, are owned by the summary.
const MethodConsumption = struct {
    params: []u8,
    props: [][]u8,

    fn deinit(self: MethodConsumption, allocator: Allocator) void {
        allocator.free(self.params);
        for (self.props) |key| allocator.free(key);
        allocator.free(self.props);
    }
};

/// N-109: method name -> what that method consumes.
const ConsumedParamSummary = std.StringHashMapUnmanaged(MethodConsumption);

/// N-453: a `ctx: runar.StatefulContext` parameter — a handle, not a value.
fn isStatefulContextParam(p: types.ParamNode) bool {
    return std.mem.eql(u8, p.type_name, "StatefulContext");
}

/// N-453: a method's parameter count without its StatefulContext handles.
fn valueParamCount(params: []const types.ParamNode) usize {
    var n: usize = 0;
    for (params) |p| {
        if (!isStatefulContextParam(p)) n += 1;
    }
    return n;
}

fn freeConsumedParamSummary(allocator: Allocator, summary: *ConsumedParamSummary) void {
    var it = summary.iterator();
    while (it.next()) |entry| entry.value_ptr.deinit(allocator);
    summary.deinit(allocator);
    allocator.destroy(summary);
}

fn consumedIndices(func_name: []const u8) ?[]const u8 {
    const map = std.StaticStringMap([]const u8).initComptime(.{
        .{ "checkSig", &[_]u8{0} },
        .{ "checkMultiSig", &[_]u8{0} },
        .{ "checkPreimage", &[_]u8{0} },
    });
    return map.get(func_name);
}

// ============================================================================
// Type checker
// ============================================================================

const TypeChecker = struct {
    allocator: Allocator,
    contract: ContractNode,
    errors: std.ArrayListUnmanaged([]const u8),
    /// N-463: parallel to `errors`; see `TypeCheckResult.error_locations`.
    error_locs: std.ArrayListUnmanaged(?types.SourceLocation) = .empty,
    /// N-472: the statement being checked, TS's `currentStmtLoc`: where an
    /// error about an argument or call anchors when the argument itself
    /// carries no location (a literal, or a call with no arguments).
    current_stmt_loc: ?types.SourceLocation = null,
    prop_types: std.StringHashMapUnmanaged(RunarType),
    /// Element type of each `FixedArray<T, N>` property, for the T that this
    /// tier can actually name. Populated only when T is a scalar: a nested
    /// `FixedArray<FixedArray<..>, N>` records `.fixed_array` as its element
    /// and loses the leaf type at parse time, so it is deliberately absent
    /// here rather than guessed. R-073 / CL-BUG-168.
    prop_elem_types: std.StringHashMapUnmanaged(RunarType),
    /// D12 FE-F1: leaf type of each nested `FixedArray<FixedArray<T, M>, N>`
    /// property, so `this.grid[a][b]` is typed `T` as in the TS reference.
    prop_leaf_types: std.StringHashMapUnmanaged(RunarType) = .empty,
    /// F-0034: declared FixedArray nesting depth of each FixedArray property.
    prop_array_depths: std.StringHashMapUnmanaged(u32) = .empty,
    method_sigs: std.StringHashMapUnmanaged(FuncSig),
    /// Origin keys of affine values consumed in the current scope.
    /// 2026-04-30 audit finding F6.
    consumed_values: std.StringHashMapUnmanaged(bool),
    /// Maps a local name to the canonical affine origin keys it
    /// aliases. Populated by `const_decl` / `let_decl` of an affine
    /// type whose initializer is itself an affine origin, and (F-0129)
    /// by any local whose initializer carries affine origins (an upcast
    /// to ByteString, a ternary, an array literal). A key may repeat (an
    /// array literal naming one Sig twice). The slices are owned (free
    /// with `clearAffineAliases`); the keys inside them are borrowed.
    affine_aliases: std.StringHashMapUnmanaged([]const []const u8),
    /// F-110: for every enclosing loop that may run two or more times, the
    /// env scope index its loop variable and body bindings live at (innermost
    /// last). A bounded loop is unrolled `count` times, so consuming an affine
    /// value bound below the innermost index happens once per iteration.
    repeating_loop_scopes: std.ArrayListUnmanaged(usize) = .empty,
    /// Pre-allocated `prop:<name>` origin keys for each contract
    /// property, owned by this checker. Avoids per-lookup allocation
    /// in the affine consumption check.
    prop_origin_keys: std.StringHashMapUnmanaged([]u8),
    stateful_ctx_params: std.StringHashMapUnmanaged(void),
    /// N-109: for every contract method, the indices of the parameters it
    /// consumes (directly or through further helper calls). Private helpers
    /// are inlined, so a call consumes the arguments at those positions.
    /// Computed lazily by `consumedParamSummary`; owned by this checker only
    /// when `owns_consumed_params` (scratch checkers borrow the caller's).
    consumed_params: ?*ConsumedParamSummary = null,
    owns_consumed_params: bool = false,
    /// D12 FE-F4: inferred return types of undeclared private methods, by
    /// method name. Owned by the top-level checker (`owns_return_memo`);
    /// every scratch checker borrows the same map, so the recursion guard
    /// (`.unknown` while a helper's own type is being inferred) is shared.
    return_memo: ?*ReturnMemo = null,
    owns_return_memo: bool = false,
    /// D12 FE-F4: the types of the `return` values seen while checking, when
    /// this is a return-type inference scratch checker.
    return_sink: ?*std.ArrayListUnmanaged(RunarType) = null,
    /// D12 FE-F4: the method being checked (null in the constructor), whose
    /// declared return type every `return <expr>` must satisfy.
    current_method: ?MethodNode = null,
    /// D12 FE-F4: types of the `return` values of the method being checked,
    /// in order (the incompatible-returns rule in `checkMethod`).
    current_return_types: std.ArrayListUnmanaged(RunarType) = .empty,
    /// D12 FE-F4: a return-type inference scratch checker only needs types;
    /// it skips the affine-consumption bookkeeping (whose diagnostics it would
    /// discard anyway), which would otherwise build a helper-summary per call.
    skip_affine: bool = false,

    fn init(allocator: Allocator, contract: ContractNode) !TypeChecker {
        var self = TypeChecker{
            .allocator = allocator,
            .contract = contract,
            .errors = .empty,
            .prop_types = .empty,
            .prop_elem_types = .empty,
            .method_sigs = .empty,
            .consumed_values = .empty,
            .affine_aliases = .empty,
            .prop_origin_keys = .empty,
            .stateful_ctx_params = .empty,
        };

        // Register property types and pre-allocate `prop:<name>`
        // origin keys for affine tracking.
        for (contract.properties) |prop| {
            try self.prop_types.put(allocator, prop.name, prop.type_info);
            if (prop.fixed_array_depth > 0) try self.prop_array_depths.put(allocator, prop.name, prop.fixed_array_depth);
            if (prop.type_info == .fixed_array and
                prop.fixed_array_element != .unknown and
                prop.fixed_array_element != .fixed_array)
            {
                try self.prop_elem_types.put(allocator, prop.name, prop.fixed_array_element);
            }
            if (prop.type_info == .fixed_array and prop.fixed_array_element == .fixed_array and
                prop.fixed_array_leaf != .unknown and prop.fixed_array_leaf != .fixed_array)
            {
                try self.prop_leaf_types.put(allocator, prop.name, prop.fixed_array_leaf);
            }
            const key = try std.fmt.allocPrint(allocator, "prop:{s}", .{prop.name});
            try self.prop_origin_keys.put(allocator, prop.name, key);
        }

        // StatefulSmartContract gets implicit txPreimage property
        if (contract.parent_class == .stateful_smart_contract) {
            try self.prop_types.put(allocator, "txPreimage", .sig_hash_preimage);
            // N-288: and an origin key for it, so `this.txPreimage` is
            // tracked as an affine origin like every other property (the TS
            // reference keys it `prop:txPreimage`). Without one, consuming it
            // twice -- directly or through a helper -- went unnoticed.
            const gop = try self.prop_origin_keys.getOrPut(allocator, "txPreimage");
            if (!gop.found_existing) {
                gop.value_ptr.* = try std.fmt.allocPrint(allocator, "prop:{s}", .{"txPreimage"});
            }
        }

        // Register method signatures
        // N-453: a StatefulContext parameter is a compiler-re-injected
        // handle, not a value: it is not part of a method's call arity (a
        // `self.helper(ctx, ...)` call site drops the bare handle, see
        // `withoutStatefulContextArgs`).
        for (contract.methods) |method| {
            const params = try allocator.alloc(RunarType, valueParamCount(method.params));
            var n: usize = 0;
            for (method.params) |p| {
                if (isStatefulContextParam(p)) continue;
                params[n] = p.type_info;
                n += 1;
            }
            // D12 FE-F4: a private method's return type is resolved on first
            // use by `methodSig` (declared, else inferred from the body with
            // the full environment); `.unknown` here is only a placeholder.
            const ret: RunarType = if (method.is_public) .void else .unknown;
            try self.method_sigs.put(allocator, method.name, .{ .params = params, .return_type = ret });
        }

        return self;
    }

    fn deinit(self: *TypeChecker) void {
        self.error_locs.deinit(self.allocator);
        self.current_return_types.deinit(self.allocator);
        // Free method sig param slices we allocated
        var it = self.method_sigs.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.params.len > 0) self.allocator.free(entry.value_ptr.params);
        }
        self.method_sigs.deinit(self.allocator);
        self.prop_types.deinit(self.allocator);
        self.prop_elem_types.deinit(self.allocator);
        self.prop_leaf_types.deinit(self.allocator);
        self.prop_array_depths.deinit(self.allocator);
        self.consumed_values.deinit(self.allocator);
        self.clearAffineAliases();
        self.affine_aliases.deinit(self.allocator);
        self.repeating_loop_scopes.deinit(self.allocator);
        var keys_it = self.prop_origin_keys.iterator();
        while (keys_it.next()) |entry| self.allocator.free(entry.value_ptr.*);
        self.prop_origin_keys.deinit(self.allocator);
        self.stateful_ctx_params.deinit(self.allocator);
        if (self.owns_consumed_params) {
            if (self.consumed_params) |summary| freeConsumedParamSummary(self.allocator, summary);
        }
        if (self.owns_return_memo) {
            if (self.return_memo) |memo| {
                memo.deinit(self.allocator);
                self.allocator.destroy(memo);
            }
        }
        // Note: self.errors ownership transfers to caller via toOwnedSlice
    }

    /// N-109: run the affine checker over each method body with throwaway
    /// diagnostics and record which parameters end up consumed. Reusing the
    /// checker inherits alias, if-arm and loop handling. Consumption only
    /// grows as summaries grow, so iterating until no entry changes
    /// terminates, also for recursive call graphs (refused separately by the
    /// validator). Mirrors `consumedParamSummary` in the TS reference
    /// 03-typecheck.ts.
    fn consumedParamSummary(allocator: Allocator, contract: ContractNode) !*ConsumedParamSummary {
        const summary = try allocator.create(ConsumedParamSummary);
        summary.* = .empty;
        errdefer freeConsumedParamSummary(allocator, summary);
        for (contract.methods) |method| {
            try summary.put(allocator, method.name, .{
                .params = try allocator.alloc(u8, 0),
                .props = try allocator.alloc([]u8, 0),
            });
        }
        var changed = true;
        while (changed) {
            changed = false;
            for (contract.methods) |method| {
                var scratch = try TypeChecker.init(allocator, contract);
                defer {
                    for (scratch.errors.items) |msg| allocator.free(msg);
                    scratch.errors.deinit(allocator);
                    scratch.deinit();
                }
                scratch.consumed_params = summary;
                const consumed = try scratch.consumedParamIndices(method);
                const slot = summary.getPtr(method.name).?;
                if (consumed.params.len != slot.params.len or consumed.props.len != slot.props.len) {
                    slot.deinit(allocator);
                    slot.* = consumed;
                    changed = true;
                } else {
                    consumed.deinit(allocator);
                }
            }
        }
        return summary;
    }

    /// N-109: the indices of `method`'s parameters its body consumes, and
    /// (N-288) the `prop:<name>` property origins it consumes. The caller
    /// owns the result (free with `MethodConsumption.deinit`).
    fn consumedParamIndices(self: *TypeChecker, method: MethodNode) !MethodConsumption {
        var env = try TypeEnv.init(self.allocator);
        defer env.deinit();
        self.consumed_values.clearRetainingCapacity();
        self.clearAffineAliases();
        self.stateful_ctx_params.clearRetainingCapacity();
        for (method.params) |param| {
            // N-453: the handle is not a value, so it is not bound: a bare
            // `ctx` anywhere but a `self.helper(ctx, ...)` argument is an
            // undefined variable.
            if (isStatefulContextParam(param)) {
                try self.stateful_ctx_params.put(self.allocator, param.name, {});
                continue;
            }
            env.define(param.name, param.type_info);
        }
        self.checkStatements(method.body, &env);
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(self.allocator);
        // N-453: indices into the ctx-free parameter list, which is what a
        // call site's ctx-free argument list lines up with.
        var i: usize = 0;
        for (method.params) |param| {
            if (isStatefulContextParam(param)) continue;
            if (self.consumed_values.get(param.name) orelse false) {
                try out.append(self.allocator, @intCast(i));
            }
            i += 1;
        }
        var props: std.ArrayListUnmanaged([]u8) = .empty;
        errdefer {
            for (props.items) |key| self.allocator.free(key);
            props.deinit(self.allocator);
        }
        var it = self.consumed_values.iterator();
        while (it.next()) |entry| {
            if (!entry.value_ptr.* or !std.mem.startsWith(u8, entry.key_ptr.*, "prop:")) continue;
            const key = try self.allocator.dupe(u8, entry.key_ptr.*);
            props.append(self.allocator, key) catch |err| {
                self.allocator.free(key);
                return err;
            };
        }
        std.mem.sort([]u8, props.items, {}, struct {
            fn lessThan(_: void, a: []u8, b: []u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.lessThan);
        const params = try out.toOwnedSlice(self.allocator);
        errdefer self.allocator.free(params);
        return .{ .params = params, .props = try props.toOwnedSlice(self.allocator) };
    }

    /// One emitted state value: what the state continuation actually carries.
    /// `type_info` is `.unknown` for the leaf of a nested FixedArray, whose
    /// scalar type this tier's AST does not record.
    const StateSlot = struct { name: []const u8, type_info: RunarType };

    /// The mutable state as `addOutput` sees it — one slot per value the
    /// continuation carries, NOT one per declared property.
    ///
    /// N-107: `expand_fixed_arrays` (pass 3b) runs after this one and splits a
    /// FixedArray property into one scalar sibling per element, so the DECLARED
    /// property list is not the emitted state. The naming mirrors that pass
    /// (`<root>__<i>`, `<root>__<i>__<j>` for a nested array) so a diagnostic
    /// names the synthetic property the next pass will create.
    ///
    /// Names for expanded slots are allocated and appended to `owned`; the
    /// caller frees them. A zero length is already a parse/validate error, so
    /// the property is kept whole in that case and this rule never fires on a
    /// contract that is going to be rejected for a better reason.
    fn collectStateSlots(
        self: *TypeChecker,
        out: *std.ArrayListUnmanaged(StateSlot),
        owned: *std.ArrayListUnmanaged([]u8),
    ) void {
        for (self.contract.properties) |p| {
            if (p.readonly) continue;
            if (p.type_info != .fixed_array or p.fixed_array_length == 0) {
                out.append(self.allocator, .{ .name = p.name, .type_info = p.type_info }) catch return;
                continue;
            }
            // F-0467 / F-0210: the parsers record the leaf type and every
            // level's length of a nested array.
            const nested = p.fixed_array_element == .fixed_array and p.fixed_array_nested_length > 0;
            const leaf = if (nested) p.fixed_array_leaf else p.fixed_array_element;
            var lengths: std.ArrayListUnmanaged(u32) = .empty;
            defer lengths.deinit(self.allocator);
            lengths.append(self.allocator, p.fixed_array_length) catch return;
            if (nested) {
                lengths.append(self.allocator, p.fixed_array_nested_length) catch return;
                lengths.appendSlice(self.allocator, p.fixed_array_deeper_lengths) catch return;
            }
            self.appendArraySlots(out, owned, p.name, lengths.items, leaf) catch return;
        }
    }

    /// The leaves of the array `name`, in declaration order. `lengths` holds
    /// one length per level, outermost first.
    fn appendArraySlots(
        self: *TypeChecker,
        out: *std.ArrayListUnmanaged(StateSlot),
        owned: *std.ArrayListUnmanaged([]u8),
        name: []const u8,
        lengths: []const u32,
        leaf: RunarType,
    ) error{OutOfMemory}!void {
        var i: u32 = 0;
        while (i < lengths[0]) : (i += 1) {
            const nm = try std.fmt.allocPrint(self.allocator, "{s}__{d}", .{ name, i });
            owned.append(self.allocator, nm) catch |err| {
                self.allocator.free(nm);
                return err;
            };
            if (lengths.len > 1) {
                try self.appendArraySlots(out, owned, nm, lengths[1..], leaf);
            } else {
                try out.append(self.allocator, .{ .name = nm, .type_info = leaf });
            }
        }
    }

    fn addError(self: *TypeChecker, comptime fmt: []const u8, args: anytype) void {
        self.addErrorAt(null, fmt, args);
    }

    /// F-0034: an index chain is a FixedArray element only while it stays
    /// inside the root property's declared nesting. `this.arr[i][0] = v` on a
    /// 1-D `arr` indexes a bigint, which is not an lvalue; it used to compile
    /// with the write and the state continuation dropped. Refused here when
    /// the root is a FixedArray property (`prop_array_depths`). A byte `b[i]`
    /// of a ByteString is not an lvalue either (F-1420): the validator refuses
    /// `=` and `op=` on every other root first (N-002), and `++` / `--`, for
    /// which `any_root` is set, are refused here.
    fn refuseOverIndexedTarget(self: *TypeChecker, target: types.IndexAccess, loc: ?types.SourceLocation, any_root: bool) void {
        var depth: u32 = 1;
        var root = target.object;
        while (root == .index_access) {
            depth += 1;
            root = root.index_access.object;
        }
        const nesting = switch (root) {
            .property_access => |pa| self.prop_array_depths.get(pa.property),
            else => null,
        };
        if (nesting == null and !any_root) return;
        if (depth > nesting orelse 0) self.addErrorAt(loc, "{s}", .{types.INVALID_ASSIGNMENT_TARGET});
    }

    /// F-0467: the leaf type of an index-chain write target
    /// `this.<prop>[i][j]` (or the bare `<prop>[i][j]` some surfaces parse
    /// when no local or parameter shadows the name) on a nested FixedArray
    /// property, or null when the chain is anything else. F-0210: at any
    /// depth, when the chain has one index per declared level.
    fn nestedWriteLeafType(self: *TypeChecker, target: types.IndexAccess, env: *TypeEnv) ?RunarType {
        if (target.object != .index_access) return null;
        var levels: u32 = 1;
        var root = target.object;
        while (root == .index_access) {
            levels += 1;
            root = root.index_access.object;
        }
        const name = switch (root) {
            .property_access => |pa| blk: {
                if (!std.mem.eql(u8, pa.object, "this")) return null;
                break :blk pa.property;
            },
            .identifier => |id| blk: {
                if (env.lookup(id) != null) return null;
                break :blk id;
            },
            else => return null,
        };
        if ((self.prop_array_depths.get(name) orelse 2) != levels) return null;
        return self.prop_leaf_types.get(name);
    }

    /// F-0030: refuse a write to the bare name `name` when it is no local and
    /// no parameter but is a contract property. A name that is not a property
    /// either is refused by the identifier arm ("Undefined variable"); `_` is
    /// the discard target.
    fn refuseBarePropertyWrite(self: *TypeChecker, name: []const u8, env: *TypeEnv) void {
        if (std.mem.eql(u8, name, "_")) return;
        if (env.lookup(name) != null or self.prop_types.get(name) == null) return;
        self.addError(BARE_PROPERTY_WRITE_FMT, .{ name, name });
    }

    /// The signature a call of contract method `name` sees, with a private
    /// method's return type resolved (D12 FE-F4), or null when `name` is not a
    /// contract method.
    fn methodSig(self: *TypeChecker, name: []const u8) ?FuncSig {
        var method_sig = self.method_sigs.get(name) orelse return null;
        for (self.contract.methods) |m| {
            if (!std.mem.eql(u8, m.name, name)) continue;
            if (!m.is_public) method_sig.return_type = self.methodReturnType(m);
            break;
        }
        return method_sig;
    }

    /// D12 FE-F4: what a call of private method `method` evaluates to.
    ///
    /// A declared return type is authoritative (`checkStatement` enforces it
    /// on every `return`). Without one (Ruby has no syntax for it; TypeScript
    /// may omit it) the body is type-checked by a scratch checker with the real
    /// parameter environment and the types of its `return` values are unified.
    /// Values that do not unify, and a helper reached again while its own type
    /// is being inferred, are `.unknown`: every operator whose lowering depends
    /// on the type then refuses to compile instead of guessing. Mirrors
    /// `methodReturnType` in the TS reference 03-typecheck.ts.
    fn methodReturnType(self: *TypeChecker, method: MethodNode) RunarType {
        if (method.return_type) |t| return t;
        const memo = self.return_memo orelse m: {
            const created = self.allocator.create(ReturnMemo) catch return .unknown;
            created.* = .empty;
            self.return_memo = created;
            self.owns_return_memo = true;
            break :m created;
        };
        if (memo.get(method.name)) |known| return known;
        // Recursion guard; validate refuses recursion anyway.
        memo.put(self.allocator, method.name, .unknown) catch return .unknown;

        var scratch = TypeChecker.init(self.allocator, self.contract) catch return .unknown;
        defer {
            for (scratch.errors.items) |msg| self.allocator.free(msg);
            scratch.errors.deinit(self.allocator);
            scratch.deinit();
        }
        scratch.return_memo = memo;
        scratch.skip_affine = true;
        var sink: std.ArrayListUnmanaged(RunarType) = .empty;
        defer sink.deinit(self.allocator);
        scratch.return_sink = &sink;
        scratch.checkMethodBody(method);

        const inferred = unifyReturnTypes(sink.items);
        memo.put(self.allocator, method.name, inferred) catch {};
        return inferred;
    }

    /// N-463: `addError` anchored at `loc` -- the offending expression's
    /// first token, where the TS reference anchors it -- when known.
    fn addErrorAt(self: *TypeChecker, loc: ?types.SourceLocation, comptime fmt: []const u8, args: anytype) void {
        var msg = std.fmt.allocPrint(self.allocator, fmt, args) catch return;
        // N-321: a message may echo user-written source text of any length; cap it.
        if (msg.len > MAX_DIAGNOSTIC_BYTES) {
            var cut: usize = MAX_DIAGNOSTIC_BYTES;
            while (cut > 0 and (msg[cut] & 0xC0) == 0x80) cut -= 1;
            const capped = std.fmt.allocPrint(self.allocator, "{s}...({d} more bytes elided)", .{ msg[0..cut], msg.len - cut }) catch {
                self.allocator.free(msg);
                return;
            };
            self.allocator.free(msg);
            msg = capped;
        }
        self.error_locs.ensureUnusedCapacity(self.allocator, 1) catch {
            self.allocator.free(msg);
            return;
        };
        self.errors.append(self.allocator, msg) catch {
            self.allocator.free(msg);
            return;
        };
        self.error_locs.appendAssumeCapacity(loc);
    }

    /// N-472: the anchor of an error about argument `i`: the argument's own
    /// position, else the statement, as TS's
    /// `args[i].sourceLocation ?? currentStmtLoc`. A literal argument has no
    /// location in TS, whatever token position this tier recorded.
    fn argErrorLoc(self: *const TypeChecker, arg_locs: []const ?types.SourceLocation, args: []const Expression, i: usize) ?types.SourceLocation {
        if (i < args.len and isLocationlessLiteral(args[i])) return self.current_stmt_loc;
        return argLoc(arg_locs, args, i) orelse self.current_stmt_loc;
    }

    // ------------------------------------------------------------------
    // Top-level checks
    // ------------------------------------------------------------------

    /// N-234: a scalar property initializer whose literal type does not
    /// match the declared property type compiled without complaint on
    /// every tier (`readonly x: bigint = toByteString('ab')` emitted a
    /// locking script that pushes a byte string where the contract's own
    /// arithmetic expects a script NUMBER). The validator only checks that
    /// an initializer IS a literal of one of the three families, never
    /// that it is a literal OF THE DECLARED TYPE. FixedArray properties
    /// are skipped here: their element-type check already lives in
    /// expand_fixed_arrays.zig (N-133), which runs on the expanded array
    /// elements, not the whole-array initializer this pass sees. Mirrors
    /// the TS reference's method of the same name in 03-typecheck.ts.
    fn checkPropertyInitializers(self: *TypeChecker) void {
        for (self.contract.properties) |prop| {
            const initializer = prop.initializer orelse continue;
            if (prop.type_info == .fixed_array) continue;
            const init_type = inferExprTypeStatic(initializer);
            if (init_type == .unknown) continue;
            if (!isSubtype(init_type, prop.type_info)) {
                self.addError("type '{s}' is not assignable to type '{s}'", .{
                    types.runarTypeToString(init_type),
                    types.runarTypeToString(prop.type_info),
                });
            }
        }
    }

    fn checkConstructor(self: *TypeChecker) void {
        var env = TypeEnv.init(self.allocator) catch return;
        defer env.deinit();

        self.consumed_values.clearRetainingCapacity();
        self.clearAffineAliases();
        self.stateful_ctx_params.clearRetainingCapacity();

        const ctor = self.contract.constructor;
        for (ctor.params) |param| env.define(param.name, param.type_info);
        for (self.contract.properties) |prop| env.define(prop.name, prop.type_info);

        self.current_method = null;
        // D12 FE-F1: ANF lowering lowers the super arguments and, when the
        // surface has one, the explicit constructor body (R-040) -- else the
        // derived assignments -- and reads the operand family this pass
        // records on every typed operator in them, so exactly those are
        // checked here, as the TS reference checks `ctor.body`.
        for (ctor.super_args) |arg| _ = self.inferExprType(arg, &env);
        if (ctor.body.len > 0) {
            self.checkStatements(ctor.body, &env);
        } else {
            for (ctor.assignments) |assign| {
                _ = self.inferExprType(assign.value, &env);
            }
        }
    }

    /// The body of `method` in a fresh environment of its parameters. Split
    /// out of `checkMethod` for the FE-F4 return-type inference scratch.
    // `let p = []` takes its element type from a later assignment. A use may
    // come before that assignment in the text and after it at run time (a loop),
    // so the body is checked again with the types the pass learned, until it
    // learns none. Loops are not re-checked on their own: that is exponential
    // in their nesting depth.
    fn checkMethodBody(self: *TypeChecker, method: MethodNode) void {
        const prev_method = self.current_method;
        self.current_method = method;
        defer self.current_method = prev_method;

        var learned: std.AutoHashMapUnmanaged(usize, RunarType) = .empty;
        defer learned.deinit(self.allocator);
        const error_count = self.errors.items.len;
        const loc_count = self.error_locs.items.len;
        const sink_count = if (self.return_sink) |sink| sink.items.len else 0;

        var pass: usize = 1;
        while (true) : (pass += 1) {
            const known = learned.count();
            var env = TypeEnv.init(self.allocator) catch return;
            defer env.deinit();
            env.learned = learned;
            learned = .empty;

            self.consumed_values.clearRetainingCapacity();
            self.clearAffineAliases();
            self.stateful_ctx_params.clearRetainingCapacity();

            for (method.params) |param| {
                // N-453: not bound — see consumedParamIndices.
                if (isStatefulContextParam(param)) {
                    self.stateful_ctx_params.put(self.allocator, param.name, {}) catch {};
                    continue;
                }
                env.define(param.name, param.type_info);
            }

            self.current_return_types.clearRetainingCapacity();
            self.checkStatements(method.body, &env);

            learned = env.learned;
            env.learned = .empty;
            if (learned.count() == known) break;
            if (pass == MAX_TYPING_PASSES) {
                self.addErrorAt(method.source_loc, "Method '{s}': too many empty arrays are copied before they are assigned; assign each before it is copied", .{method.name});
                break;
            }
            for (self.errors.items[error_count..]) |msg| self.allocator.free(msg);
            self.errors.shrinkRetainingCapacity(error_count);
            self.error_locs.shrinkRetainingCapacity(loc_count);
            if (self.return_sink) |sink| sink.shrinkRetainingCapacity(sink_count);
        }
    }

    fn checkMethod(self: *TypeChecker, method: MethodNode) void {
        self.checkMethodBody(method);

        // D12 FE-F4: an undeclared private return type is inferred by unifying
        // the returned values. Values that do not unify used to be typed by
        // the FIRST return (so `if (c) return 1n; return true;` was a bigint);
        // now the call would be `unknown`, which `assert` / `if` still accept.
        // Refuse it here, as the TS reference does.
        if (!method.is_public and method.return_type == null) {
            const seen = self.current_return_types.items;
            var any_unknown = false;
            for (seen) |t| {
                if (t == .unknown) any_unknown = true;
            }
            if (seen.len > 0 and !any_unknown and unifyReturnTypes(seen) == .unknown) {
                var list: std.ArrayListUnmanaged(u8) = .empty;
                defer list.deinit(self.allocator);
                for (seen, 0..) |t, i| {
                    var dup = false;
                    for (seen[0..i]) |u| {
                        if (u == t) dup = true;
                    }
                    if (dup) continue;
                    if (list.items.len > 0) list.appendSlice(self.allocator, ", ") catch {};
                    list.print(self.allocator, "'{s}'", .{tsTypeName(t)}) catch {};
                }
                self.addErrorAt(method.source_loc, INCOMPATIBLE_RETURN_TYPES_FMT, .{ method.name, list.items });
            }
        }

        // N-511: a private method that declares a non-void return type, or
        // that declares none but returns a non-void value on some path, must
        // return a value on every path (rule: `returnsOnEveryPath`).
        if (!method.is_public) {
            const missing = hasBareReturn(method.body) or !returnsOnEveryPath(method.body);
            if (method.return_type) |declared| {
                if (declared != .void and missing) {
                    self.addErrorAt(method.source_loc, MISSING_RETURN_FMT, .{
                        method.name,
                        if (method.return_type_name.len > 0) method.return_type_name else tsTypeName(declared),
                    });
                }
            } else if (missing) {
                for (self.current_return_types.items) |t| {
                    if (t != .void) {
                        self.addErrorAt(method.source_loc, UNDECLARED_MISSING_RETURN_FMT, .{method.name});
                        break;
                    }
                }
            }
        }

        // F-0040: in a private method, a `return` must be in tail position.
        if (!method.is_public) {
            var non_tail: std.ArrayListUnmanaged(?types.SourceLocation) = .empty;
            defer non_tail.deinit(self.allocator);
            collectNonTailReturns(self.allocator, method.body, &non_tail);
            for (non_tail.items) |loc| {
                self.addErrorAt(loc orelse method.source_loc, NON_TAIL_RETURN_FMT, .{method.name});
            }
        }

        // Crit-3 (BSVM Phase 13) — reject mixing requireOutputP2PKH with
        // addDataOutput in the same method body. v1 of the intrinsic assumes
        // a fixed 34-byte per-output stride; a variable-length OP_RETURN
        // output silently breaks the byte-offset computation.
        //
        // F-075: all three guards here read the method's effects through
        // anf_lower's transitive continuation predicates, which follow the
        // private-helper call graph — the same analysis ANF lowering injects
        // the continuation from, and ANF lowering inlines private helpers. A
        // body-local walk let a developer disable every guard by moving the
        // triggering call into a helper.
        const has_require_p2pkh = anf_lower.methodCallsRequireOutputP2PKH(method, self.contract, false);
        const has_add_data_output = anf_lower.methodHasAddDataOutput(method, self.contract);
        if (has_require_p2pkh and has_add_data_output) {
            self.addError(
                "method '{s}' mixes requireOutputP2PKH() with addDataOutput() — " ++
                    "v1 of the intrinsic assumes a fixed 34-byte output stride and " ++
                    "variable-length OP_RETURN outputs break the offset computation; " ++
                    "split the addDataOutput call into a separate method",
                .{method.name},
            );
        }

        // Reject requireOutputP2PKH(0) in a StatefulSmartContract method whose
        // implicit single-output state continuation ALSO claims output 0. A
        // method that mutates state but uses no this.addOutput()/addRawOutput()
        // re-creates the contract's own (large codePart) script at output 0;
        // requiring output 0 to also be a 34-byte P2PKH is impossible
        // (codePart >= 253 bytes forces a 3-byte CompactSize length prefix,
        // never the P2PKH template's 0x19), so the contract is PERMANENTLY
        // unspendable. The terminal case (no state mutation -> no continuation)
        // stays valid.
        //
        // R-300: "addOutput/addRawOutput layouts are left to the developer" used
        // to finish that sentence, and it was wrong — no layout the developer can
        // pick makes the offsets work. this.addOutput(...) writes the continuation
        // (codePart plus serialised state, hundreds of bytes) at output 0, so
        // outputIndex*34 lands INSIDE that script for every index. addRawOutput's
        // length is a runtime value, so the stride cannot be proven there either.
        // See conformance/negatives/N34-p2pkh-index-with-state-output.runar.ts.
        // Mirrors compilers/../03-typecheck.ts analyzeMethodOutputSignals.
        if (self.contract.parent_class == .stateful_smart_contract) {
            const has_state_output = anf_lower.methodHasAddOutput(method, self.contract);
            if (has_require_p2pkh and has_state_output) {
                self.addError(
                    "method '{s}' mixes requireOutputP2PKH() with this.addOutput()/addRawOutput() — " ++
                        "the intrinsic reads output i at byte offset i*34, which is only correct when " ++
                        "every earlier output is exactly 34 bytes, and a state-continuation output never " ++
                        "is (codePart plus serialised state). The assertion would read bytes from the " ++
                        "middle of the contract's own locking script, so the contract would be " ++
                        "permanently unspendable. Assert the payment from a separate method that emits " ++
                        "no output of its own",
                    .{method.name},
                );
            }
            if (anf_lower.methodCallsRequireOutputP2PKH(method, self.contract, true) and
                continuation_rules.mutatesState(method, self.contract) and
                !has_state_output)
            {
                self.addError(
                    "method '{s}' calls requireOutputP2PKH(0, ...) but also mutates state " ++
                        "without this.addOutput()/addRawOutput() — the auto-injected single-output state " ++
                        "continuation already claims output 0 (the contract's codePart), so output 0 cannot " ++
                        "simultaneously be the required 34-byte P2PKH. This contract would be permanently " ++
                        "unspendable. Assert the bond on a non-continuation output index, or make the method " ++
                        "terminal (no state mutation)",
                    .{method.name},
                );
            }

            // D18: in a method that declares its own outputs, a path that
            // writes state and reaches no addOutput drops its write (see
            // continuation_rules.zig).
            const continuation: continuation_rules.Verdict =
                if (method.is_public) continuation_rules.continuationVerdict(method, self.contract) else .none;
            if (continuation == .dropped) {
                self.addError(continuation_rules.DROPPED_CONTINUATION_FMT, .{method.name});
            }
            // D27: a write after a path's last addOutput is dead on chain (see
            // continuation_rules.zig).
            if (continuation == .dead_write) {
                self.addError(continuation_rules.DEAD_STATE_WRITE_FMT, .{method.name});
            }
            // F-0163: an output that names no input.
            if (continuation == .unbound_output) {
                self.addError(continuation_rules.UNBOUND_OUTPUT_FMT, .{method.name});
            }
        }

        // D26: a lower-bound locktime gate needs an asserted domain pin on its
        // path (locktime_domain.zig), in stateless and stateful contracts
        // alike. Here, beside D18 / D27, so a contract's other typecheck errors
        // (D14's unchecked-preimage extractor among them) are still reported.
        if (method.is_public and locktime_domain.contractReadsLocktime(self.contract) and
            locktime_domain.hasUnpinnedLocktimeGate(self.contract, method))
        {
            self.addError(locktime_domain.LOCKTIME_DOMAIN_FMT, .{method.name});
        }
        // A bare super(...) is the base-constructor call in every lowerer, so a
        // method of that name never ran and its assert was dropped. Refused here,
        // not in the validator, so that D26 above is still reported with it.
        if (std.mem.eql(u8, method.name, "super")) {
            self.addError("a method cannot be named 'super': a bare super(...) call means the base constructor and would never run " ++
                "the method, so the checks in it would be dropped. Rename the method", .{});
        }
        // currentBlockHeight() pins itself below 500000000, so a timestamp-
        // domain lower bound on it can never pass (locktime_domain.zig).
        if (locktime_domain.comparesCurrentBlockHeightToTimestamp(method)) {
            self.addError(locktime_domain.CBH_TIMESTAMP_FMT, .{method.name});
        }
    }

    /// N-323: a local annotated with a type name no tier recognises. Every
    /// parser lowers an unrecognised name to `.unknown`, and `isSubtype` treats
    /// `.unknown` as compatible with everything, so `let q: TTT = a;` used to
    /// compile. The six peer tiers answer "type 'bigint' is not assignable to
    /// type 'TTT'"; this reuses that wording, quoting the spelled name.
    fn addUnknownAnnotationError(self: *TypeChecker, init_type: RunarType, spelled: []const u8) void {
        self.addError("type '{s}' is not assignable to type '{s}'", .{
            types.runarTypeToString(init_type),
            if (spelled.len > 0) spelled else "unknown",
        });
    }

    fn checkStatements(self: *TypeChecker, stmts: []const Statement, env: *TypeEnv) void {
        for (stmts) |stmt| self.checkStatement(stmt, env);
    }

    /// The six peer tiers' validators refuse a local declared as a FixedArray.
    /// An undeclared one (`const k = [a, b]`) is legal and infers as `T[]`,
    /// which the checkMultiSig arm accepts.
    fn refuseArrayLocal(self: *TypeChecker, name: []const u8, declared: ?RunarType) void {
        if (declared == .fixed_array) {
            self.addError("Local variable '{s}' cannot be a FixedArray. Arrays are only allowed as contract properties.", .{name});
        }
    }

    fn checkStatement(self: *TypeChecker, stmt: Statement, env: *TypeEnv) void {
        // N-472: TS's `currentStmtLoc = stmt.sourceLocation ?? currentStmtLoc`.
        const stmt_loc: ?types.SourceLocation = switch (stmt) {
            .const_decl => |d| d.source_loc,
            .let_decl => |d| d.source_loc,
            .assign => |d| d.source_loc,
            .if_stmt => |d| d.source_loc,
            .for_stmt => |d| d.source_loc,
            .expr_stmt => |d| d.source_loc,
            .assert_stmt => |d| d.source_loc,
            .return_stmt => |d| d.source_loc,
        };
        if (stmt_loc != null) self.current_stmt_loc = stmt_loc;
        switch (stmt) {
            .const_decl => |decl| {
                self.refuseArrayLocal(decl.name, decl.type_info);
                const init_type = self.inferExprType(decl.value, env);
                const decl_type = if (decl.type_info) |declared| blk: {
                    if (declared == .unknown) {
                        self.addUnknownAnnotationError(init_type, decl.type_name);
                    } else if (!isSubtype(init_type, declared)) {
                        self.addError("type '{s}' is not assignable to type '{s}'", .{
                            types.runarTypeToString(init_type),
                            types.runarTypeToString(declared),
                        });
                    }
                    env.define(decl.name, declared);
                    break :blk declared;
                } else blk: {
                    env.declare(decl.name, init_type);
                    break :blk init_type;
                };
                self.recordAffineAlias(decl.name, decl.value, decl_type, env);
            },
            .let_decl => |decl| {
                self.refuseArrayLocal(decl.name, decl.type_info);
                if (decl.value) |val| {
                    const init_type = self.inferExprType(val, env);
                    const decl_type = if (decl.type_info) |declared| blk: {
                        if (declared == .unknown) {
                            self.addUnknownAnnotationError(init_type, decl.type_name);
                        } else if (!isSubtype(init_type, declared)) {
                            self.addError("type '{s}' is not assignable to type '{s}'", .{
                                types.runarTypeToString(init_type),
                                types.runarTypeToString(declared),
                            });
                        }
                        env.define(decl.name, declared);
                        break :blk declared;
                    } else blk: {
                        env.declare(decl.name, init_type);
                        break :blk init_type;
                    };
                    self.recordAffineAlias(decl.name, val, decl_type, env);
                } else {
                    // N-325: N-323 only checked the initializer branch, so a
                    // declaration WITHOUT one (`var q runar.TTT`) still compiled.
                    // There is no initializer type to quote, hence the plain form.
                    if (decl.type_info) |declared| {
                        if (declared == .unknown and decl.type_name.len > 0) {
                            self.addError("unsupported type '{s}' in local declaration of '{s}'", .{ decl.type_name, decl.name });
                        }
                    }
                    env.define(decl.name, decl.type_info orelse .unknown);
                    // F-0129: no initializer, no origins: shadows any alias
                    // of the same name for the rest of its scope.
                    self.removeAffineAlias(decl.name);
                }
            },
            .assign => |assign| {
                // R-073 / CL-BUG-168: an index-target write (`this.cells[0] = v`)
                // used to return from here with the VALUE unchecked against the
                // array's element type, so `this.cells[0] = <ByteString>` on a
                // `FixedArray<bigint, 3>` emitted a full locking script in this
                // tier while all six peer tiers rejected it. The old comment
                // blamed `expand_fixed_arrays`, but that pass runs after
                // typecheck and carries no type environment: nothing downstream
                // ever performed the check.
                //
                // The element type cannot come from `inferExprType` — its
                // `.index_access` arm returns `.unknown` unconditionally and must
                // keep doing so (see the N-019 tripwire at the bottom of this
                // file) — so it is read off the declared property instead.
                if (assign.index_target != null) {
                    self.refuseOverIndexedTarget(assign.index_target.?.*, assign.source_loc, false);
                    _ = self.inferExprType(assign.index_target.?.index, env);
                    const elem_value_type = self.inferExprType(assign.value, env);
                    // Only a direct `this.<prop>[i] = v` is checkable here.
                    // `target_is_property` is what separates it from a write to
                    // a local that merely shares the name — every one of this
                    // tier's nine surface parsers sets the flag on its
                    // index-access arm. A nested chain (`this.grid[i][j] = v`)
                    // parses with `target = "unknown"` and has no recorded leaf
                    // type, so it falls through to the pre-existing permissive
                    // behaviour.
                    if (assign.target_is_property or env.lookup(assign.target) == null) {
                        if (self.prop_elem_types.get(assign.target)) |elem_type| {
                            if (!isSubtype(elem_value_type, elem_type)) {
                                self.addError("type '{s}' is not assignable to type '{s}'", .{
                                    types.runarTypeToString(elem_value_type),
                                    types.runarTypeToString(elem_type),
                                });
                            }
                        }
                    }
                    // F-0467: a full chain (`this.g[i][j] = v`) on a
                    // nested FixedArray property is checked against the leaf
                    // type the parsers record, as the six peer tiers do.
                    if (self.nestedWriteLeafType(assign.index_target.?.*, env)) |leaf_type| {
                        if (!isSubtype(elem_value_type, leaf_type)) {
                            self.addError("type '{s}' is not assignable to type '{s}'", .{
                                types.runarTypeToString(elem_value_type),
                                types.runarTypeToString(leaf_type),
                            });
                        }
                    }
                    return;
                }
                // F-0030: `count = v` with no `this.` and no local or parameter
                // named `count`. The surface parsers set `target_is_property`
                // only for a qualified write, so this is a bare name that
                // merely coincides with a property. The six peer tiers bound a
                // fresh local and dropped the state write; this tier's lowering
                // took its `isProperty` fallback and failed later, by accident.
                // One rule, one sentence, in all seven.
                if (!assign.target_is_property) self.refuseBarePropertyWrite(assign.target, env);
                // D12 FE-F2: `this.cnt = v` for an undeclared `cnt` reached no
                // state field and silently dropped the continuation.
                if (assign.target_is_property and self.prop_types.get(assign.target) == null) {
                    self.addError("Property '{s}' does not exist on the contract", .{assign.target});
                }
                const target_type = if (self.prop_types.get(assign.target)) |t| t else (env.lookup(assign.target) orelse .unknown);
                // Whole-array reassignment (`this.cells = other`) is not a legal
                // Rúnar program at all: `expand_fixed_arrays` refuses it outright
                // ("cannot reassign entire FixedArray property"). Comparing a
                // scalar value type against `.fixed_array` here would only add a
                // second, less specific diagnostic for a program already refused,
                // so the subtype check is skipped and the later pass owns the
                // rejection.
                if (target_type == .fixed_array) {
                    _ = self.inferExprType(assign.value, env);
                    return;
                }
                const value_type = self.inferExprType(assign.value, env);
                if (!isSubtype(value_type, target_type)) {
                    self.addError("type '{s}' is not assignable to type '{s}'", .{
                        types.runarTypeToString(value_type),
                        types.runarTypeToString(target_type),
                    });
                }
                // `let p = []` has no element type until an array is assigned to it.
                if (!assign.target_is_property and target_type == RunarType.arrayOf(.unknown) and
                    value_type != RunarType.arrayOf(.unknown) and value_type.elementOf() != null)
                {
                    env.update(assign.target, value_type);
                }
            },
            .if_stmt => |if_s| {
                const cond_type = self.inferExprType(if_s.condition, env);
                if (cond_type != .boolean) {
                    self.addError("if condition must be boolean, got '{s}'", .{types.runarTypeToString(cond_type)});
                }
                // F-222: the arms are mutually exclusive, so each is checked
                // against the consumed set as it stood before the if;
                // afterwards a value consumed in either arm counts as consumed.
                // An allocation failure would silently lose a consumption, so
                // it is reported, not swallowed.
                var consumed_before = self.consumed_values.clone(self.allocator) catch {
                    self.addError("out of memory tracking affine consumption", .{});
                    return;
                };
                // F-0129: aliases follow lexical scope; each arm's
                // declarations are dropped when the arm ends.
                var aliases_before = self.snapshotAffineAliases() orelse {
                    consumed_before.deinit(self.allocator);
                    return;
                };
                env.pushScope() catch {
                    consumed_before.deinit(self.allocator);
                    freeAliasMap(self.allocator, &aliases_before);
                    return;
                };
                self.checkStatements(if_s.then_body, env);
                env.popScope();
                self.restoreAffineAliases(aliases_before);
                var consumed_after_then = self.consumed_values;
                self.consumed_values = consumed_before;
                defer consumed_after_then.deinit(self.allocator);
                if (if_s.else_body) |else_body| {
                    var aliases_before_else = self.snapshotAffineAliases() orelse return;
                    env.pushScope() catch {
                        freeAliasMap(self.allocator, &aliases_before_else);
                        self.addError("out of memory tracking affine consumption", .{});
                        return;
                    };
                    self.checkStatements(else_body, env);
                    env.popScope();
                    self.restoreAffineAliases(aliases_before_else);
                }
                var it = consumed_after_then.keyIterator();
                while (it.next()) |origin| {
                    self.consumed_values.put(self.allocator, origin.*, true) catch {
                        self.addError("out of memory tracking affine consumption", .{});
                        return;
                    };
                }
            },
            .for_stmt => |for_s| {
                const loop_scope = env.scopes.items.len;
                // F-0129: aliases declared in the loop body end with it.
                var aliases_before_loop = self.snapshotAffineAliases() orelse return;
                env.pushScope() catch {
                    freeAliasMap(self.allocator, &aliases_before_loop);
                    return;
                };
                // F-0717: `for (bool i = 0; ...)`; the parsers used to drop the type.
                if (for_s.var_type) |declared| {
                    if (declared == .unknown) {
                        self.addUnknownAnnotationError(.bigint, for_s.var_type_name);
                    } else if (!isSubtype(.bigint, declared)) {
                        self.addUnknownAnnotationError(.bigint, types.runarTypeToString(declared));
                    }
                }
                env.define(for_s.var_name, .bigint);
                // N-061 / R-065: the update clause used to be skipped entirely
                // here (and discarded outright by the parsers), so
                // `for (let i = 0n; i < 3n; undefinedFn())` compiled clean — a
                // hole in the rule that only Rúnar builtins and contract
                // methods are callable. validate.zig separately restricts the
                // clause to a unit-step advance; this is the type-level half of
                // the same guard.
                if (for_s.update) |u| self.checkStatement(u.*, env);
                // F-110: the body runs once per iteration; see
                // `repeating_loop_scopes`. An allocation failure here would
                // silently drop the guard, so it is reported, not swallowed.
                var pushed = false;
                if (loopMayRunTwice(for_s)) {
                    self.repeating_loop_scopes.append(self.allocator, loop_scope) catch {
                        self.addError("out of memory tracking loop scopes", .{});
                        env.popScope();
                        self.restoreAffineAliases(aliases_before_loop);
                        return;
                    };
                    pushed = true;
                }
                self.checkStatements(for_s.body, env);
                if (pushed) _ = self.repeating_loop_scopes.pop();
                env.popScope();
                self.restoreAffineAliases(aliases_before_loop);
            },
            .expr_stmt => |expr| {
                _ = self.inferExprType(expr.expr, env);
            },
            .assert_stmt => |assert_s| {
                const cond_type = self.inferExprType(assert_s.condition, env);
                if (cond_type != .boolean and cond_type != .unknown) {
                    self.addError("assert() condition must be boolean, got '{s}'", .{types.runarTypeToString(cond_type)});
                }
            },
            .return_stmt => |maybe_expr_r| {
                const maybe_expr = maybe_expr_r.value;
                if (maybe_expr) |expr| {
                    const value_type = self.inferExprType(expr, env);
                    if (self.return_sink) |sink| sink.append(self.allocator, value_type) catch {};
                    self.current_return_types.append(self.allocator, value_type) catch {};
                    // D12 FE-F4: the declared return type is enforced, strictly
                    // -- an unresolved value is not assignable to anything here.
                    if (self.current_method) |m| if (m.return_type) |declared| {
                        if (value_type == .unknown or !isSubtype(value_type, declared)) {
                            self.addErrorAt(maybe_expr_r.source_loc, DECLARED_RETURN_MISMATCH_FMT, .{
                                m.name,
                                tsTypeName(value_type),
                                if (m.return_type_name.len > 0) m.return_type_name else tsTypeName(declared),
                            });
                        }
                    };
                }
            },
        }
    }

    // ------------------------------------------------------------------
    // Type inference
    // ------------------------------------------------------------------

    fn inferExprType(self: *TypeChecker, expr: Expression, env: *TypeEnv) RunarType {
        return switch (expr) {
            .literal_int => .bigint,
            .literal_bigint => .bigint,
            .literal_bool => .boolean,
            .literal_bytes => .byte_string,
            .identifier => |name| {
                // A bare `this`, also a parameter or local of that name, is `<this>`
                // in every tier: nothing accepts it. It used to be `.unknown`,
                // which everything accepts, so `this.count = this;` compiled.
                if (std.mem.eql(u8, name, "this")) return .this_ref;
                if (std.mem.eql(u8, name, "super")) return .unknown;
                if (std.mem.eql(u8, name, "true") or std.mem.eql(u8, name, "false")) return .boolean;
                // The blank identifier. `_ = x` is the Go / Rust / Zig discard idiom and
                // the Go DSL frontend emits it as an assignment TARGET, so it reaches the
                // identifier arm as a name to be typed. It is a discard, not a reference:
                // nothing is being looked up, so `undefined` is the wrong word for it.
                // Measured at the parent commit, go/rust/python/zig/ruby/java all compiled
                // `_ = doubled` to the same 7652957c009c77 while TS alone refused it with
                // "Undefined variable '_'" — invariant 1 (all seven parse all nine
                // surfaces) already broken for this shape. Listing it here rather than
                // letting the new fall-through reject it keeps the six tiers' bytes and
                // brings the seventh into line.
                if (std.mem.eql(u8, name, "_")) return .unknown;
                if (env.lookup(name)) |t| return t;
                if (self.prop_types.get(name)) |t| return t;
                if (builtin_functions.get(name) != null) return .unknown; // builtin ref
                if (known_globals.get(name)) |t| return t;
                // GK-BUG-009 -- a name that resolves to nothing is an error HERE,
                // at the only pass that can see the binding environment. It used
                // to return `.unknown` silently, and `.unknown` is compatible
                // with everything under isSubtype by design (R-092), so
                // `notAThing === 1n` raised nothing. `notAThing > 1n` did raise
                // -- the bigint-family check does not admit `.unknown` -- which
                // is why R-085's `>` pin read as closed while the `===` path was
                // wide open. Where the reference is reachable from codegen,
                // stack lowering later refuses to emit an OP_0 placeholder and
                // the compile still fails, but for the wrong reason; where it is
                // NOT reachable (an uncalled private helper, a zero-iteration
                // loop) nothing fired at all and the contract compiled to a
                // locking script.
                self.addError("Undefined variable '{s}'", .{name});
                return .unknown;
            },
            .property_access => |pa| {
                // F-0252 round 2: only `this`. Every surface parser spells
                // the real receiver `this` (`self` on .zig/.rs/.py/.move, a Go
                // receiver of any name, `contract` on .move); an object named
                // "self" here is a parameter or local called `self` on a
                // surface whose receiver is `this` (.ts/.sol/.go/.java), and
                // `self.pk` used to read the contract property.
                if (std.mem.eql(u8, pa.object, "this")) {
                    if (self.prop_types.get(pa.property)) |t| return t;
                    if (self.method_sigs.get(pa.property) != null) return .unknown;
                    if (std.mem.eql(u8, pa.property, "getStateScript")) return .unknown;
                    // D12 FE-F2: an undeclared property (a typo such as this.cnt
                    // for this.count) must be an error here, or a write to it
                    // reaches no state field and the method silently loses its
                    // continuation.
                    self.addError("Property '{s}' does not exist on the contract", .{pa.property});
                    return .unknown;
                }
                if (self.stateful_ctx_params.get(pa.object) != null and std.mem.eql(u8, pa.property, "txPreimage")) {
                    return .sig_hash_preimage;
                }
                if (std.mem.eql(u8, pa.object, "SigHash")) {
                    // F-0252 round 2: only the five flags. `SigHash.limit`
                    // used to type as bigint and lower as `this.limit`. The
                    // sentence is the Rust tier's.
                    const flags = [_][]const u8{ "ALL", "NONE", "SINGLE", "FORKID", "ANYONECANPAY" };
                    for (flags) |f| {
                        if (std.mem.eql(u8, pa.property, f)) return .bigint;
                    }
                    self.addError(
                        "SigHash has no member '{s}'. The sighash flags are ALL, NONE, SINGLE, FORKID and ANYONECANPAY — all upper case.",
                        .{pa.property},
                    );
                    return .unknown;
                }
                // F-0252: a member of anything else (`p.pk` for a parameter
                // `p`, `other.f`, a chain `self.a.b`) used to type as unknown
                // and pass, and ANF lowering, which keeps only the member
                // name, then read the contract property of the same name:
                // `hash160(p.pk) == this.pkh` compared two deploy-time
                // constants and ignored the spender's key. The other six
                // tiers refuse these reads.
                self.addError(
                    "member access '.{s}' on a value other than the contract is not supported; only a contract property (this.{s}) can be read with '.'",
                    .{ pa.property, pa.property },
                );
                return .unknown;
            },
            .binary_op => |bin| self.checkBinaryExpr(bin, env),
            .unary_op => |un| self.checkUnaryExpr(un, env),
            .call => |call| self.checkCallExpr(call, env),
            .method_call => |mc| self.checkMethodCallExpr(mc, env),
            .ternary => |tern| {
                const cond_type = self.inferExprType(tern.condition, env);
                if (cond_type != .boolean) {
                    self.addError("ternary condition must be boolean, got '{s}'", .{types.runarTypeToString(cond_type)});
                }
                const cons_type = self.inferExprType(tern.then_expr, env);
                const alt_type = self.inferExprType(tern.else_expr, env);
                if (cons_type != alt_type) {
                    if (isSubtype(alt_type, cons_type)) return cons_type;
                    if (isSubtype(cons_type, alt_type)) return alt_type;
                    // N-099: arms related in NEITHER direction used to fall
                    // through to `return cons_type`, silently retyping the
                    // alternate. A ByteString and a bigint do not share a stack
                    // representation -- one is a byte string, the other a script
                    // number -- so the retyped arm leaves the wrong kind of
                    // value on the stack and everything downstream reads a type
                    // the author never wrote. ts / rust / java already refused
                    // this; go / python / zig / ruby accepted it.
                    //
                    // Ported from the TypeScript reference (Rust carries it
                    // verbatim), wording included -- hence the capital T, which
                    // differs from the lowercase house style of the condition
                    // message above. That casing divergence is pre-existing and
                    // left alone; the new message matches TS so the seven tiers
                    // agree on it.
                    //
                    // `unknown` never reaches here: isSubtype treats it as top
                    // of the lattice, so a private helper's return type is
                    // related to everything, exactly as in TS.
                    self.addErrorAt(
                        tern.location,
                        "Ternary branches have incompatible types: '{s}' and '{s}'",
                        .{ types.runarTypeToString(cons_type), types.runarTypeToString(alt_type) },
                    );
                }
                return cons_type;
            },
            .index_access => |ia| {
                const obj_type = self.inferExprType(ia.object, env);
                const idx_type = self.inferExprType(ia.index, env);
                if (!isBigintFamily(idx_type)) {
                    self.addError("array index must be bigint, got '{s}'", .{types.runarTypeToString(idx_type)});
                }
                // D12 FE-F1: a FixedArray element read is typed as the
                // array's element type, as the TS reference types `T[]`
                // indexing, so a local bound to one (`const v = this.ks[i]`)
                // keeps its type and `v === w` lowers from it.
                if (self.operandElementType(expr, env)) |elem| return elem;
                // F-1420: `b[i]` is the unsigned value of the byte at `i`.
                if (isByteFamily(obj_type)) return .bigint;
                // Only a ByteString and a FixedArray have elements: `n[0]`
                // split the bytes of a number, and `this[0]` those of an empty
                // placeholder.
                if (obj_type != .unknown and obj_type != .fixed_array and obj_type.elementOf() == null)
                    self.addError("Cannot index a value of type '{s}'", .{tsTypeName(obj_type)});
                return .unknown;
            },
            .increment => |inc| {
                if (isContinuationAmountCall(inc.operand)) self.addError("{s}", .{CONTINUATION_AMOUNT_READ_ONLY});
                if (inc.operand == .identifier) self.refuseBarePropertyWrite(inc.operand.identifier, env);
                // F-0034: `(this.a + 0n)++`, `abs(x)--`: the operand is read,
                // incremented and never written back.
                if (!types.isWritableTarget(inc.operand) and !isContinuationAmountCall(inc.operand)) self.addError("{s}", .{types.INVALID_ASSIGNMENT_TARGET});
                if (inc.operand == .index_access) self.refuseOverIndexedTarget(inc.operand.index_access.*, null, true);
                // N-019: `inferOperandType`, not `inferExprType` — a FixedArray
                // element read resolves to the array's declared element type
                // here, the same way `checkBinaryExpr` resolves its operands.
                // Safe now, and only now: `expand_fixed_arrays.zig` desugars a
                // statement-position `this.arr[i]++` into the assignment form
                // and REFUSES the expression form, so an increment that types
                // here also writes back. Before that port landed this arm had
                // to refuse, because typing it would have produced an increment
                // of a temporary with no state continuation.
                const operand_type = self.inferOperandType(inc.operand, env);
                if (!isBigintFamily(operand_type)) {
                    self.addError("++ operator requires bigint, got '{s}'", .{types.runarTypeToString(operand_type)});
                }
                return .bigint;
            },
            .decrement => |dec| {
                if (isContinuationAmountCall(dec.operand)) self.addError("{s}", .{CONTINUATION_AMOUNT_READ_ONLY});
                if (dec.operand == .identifier) self.refuseBarePropertyWrite(dec.operand.identifier, env);
                // F-0034: `(this.a + 0n)++`, `abs(x)--`: the operand is read,
                // incremented and never written back.
                if (!types.isWritableTarget(dec.operand) and !isContinuationAmountCall(dec.operand)) self.addError("{s}", .{types.INVALID_ASSIGNMENT_TARGET});
                if (dec.operand == .index_access) self.refuseOverIndexedTarget(dec.operand.index_access.*, null, true);
                const operand_type = self.inferOperandType(dec.operand, env);
                if (!isBigintFamily(operand_type)) {
                    self.addError("-- operator requires bigint, got '{s}'", .{types.runarTypeToString(operand_type)});
                }
                return .bigint;
            },
            .array_literal => |elems| {
                // F-216: compare every element to the first, as the six peer
                // tiers' generic array-literal arm does (F-063). The result is
                // `T[]`, so a local bound to the literal keeps its element
                // type. It used to be `.unknown`, which every check accepts.
                if (elems.len == 0) return RunarType.arrayOf(.unknown);
                const elem_type = self.inferExprType(elems[0], env);
                for (elems[1..]) |elem| {
                    const et = self.inferExprType(elem, env);
                    if (!isSubtype(et, elem_type) and et != .unknown) {
                        self.addError("Array element type mismatch: expected '{s}', got '{s}'", .{
                            types.runarTypeToString(elem_type),
                            types.runarTypeToString(et),
                        });
                    }
                }
                return RunarType.arrayOf(elem_type);
            },
        };
    }

    // ------------------------------------------------------------------
    // Binary expression type checking
    // ------------------------------------------------------------------

    /// N-097: type an operand of a binary expression, resolving a FixedArray
    /// ELEMENT READ (`this.<prop>[idx]`) to the array's declared element type.
    ///
    /// This is the R-073 shape (`1f8eb8a9`) applied to the read side: the type
    /// is read off the DECLARED property, at the one site that needs it, rather
    /// than taught to `inferExprType`. `inferExprType(.index_access)` still
    /// returns `.unknown` for every caller — see `operandElementType` for why
    /// that separation is load-bearing.
    ///
    /// `inferExprType` is called first and unconditionally: it is what reports
    /// "array index must be bigint" and what walks the index sub-expression for
    /// affine-consumption tracking. Only its RESULT is substituted, and only
    /// when it came back `.unknown` — a tier that already has an opinion keeps
    /// it.
    fn inferOperandType(self: *TypeChecker, expr: Expression, env: *TypeEnv) RunarType {
        const inferred = self.inferExprType(expr, env);
        if (inferred != .unknown) return inferred;
        return self.operandElementType(expr, env) orelse inferred;
    }

    /// The declared element type of `this.<prop>[idx]`, or null when the
    /// expression is not a resolvable single-level read of a FixedArray
    /// property.
    ///
    /// SCOPE — why this is not simply `inferExprType(.index_access)`:
    ///
    /// The N-019 tripwire at the bottom of this file forbids typing element
    /// reads in general, because the `.increment` / `.decrement` arms would
    /// then accept `this.board[i]++`. This tier's `expand_fixed_arrays`
    /// rewrites an increment by recursing into its operand, so a runtime-index
    /// increment becomes `increment(<read-dispatch ternary>)`: it increments a
    /// temporary, writes back to no slot, and emits no state continuation —
    /// the N-019 fund-loss defect verbatim. The pass-3b increment desugar that
    /// the other six tiers carry is not ported here.
    ///
    /// Keeping the resolution in a helper that only `checkBinaryExpr` calls is
    /// what keeps that shut: the increment arms still call `inferExprType`,
    /// still see `.unknown`, and still refuse. The tripwire test is unmodified
    /// and still passes.
    ///
    /// Only a `this.<prop>` base is resolved. A local that merely shares the
    /// array's name parses as `.identifier`, not `.property_access`, so
    /// shadowing cannot borrow the property's element type. A full chain
    /// (`this.grid[0][1]`) on a nested FixedArray property resolves to the
    /// leaf type the parsers now record (`fixed_array_leaf`, D12 FE-F1).
    fn operandElementType(self: *TypeChecker, expr: Expression, env: *TypeEnv) ?RunarType {
        const ia = switch (expr) {
            .index_access => |p| p.*,
            else => return null,
        };
        // D12 FE-F1: `this.grid[a][b]` on a nested FixedArray property is its
        // leaf type, as TS types `T[][]` indexing twice. F-0210: at any depth,
        // when the chain has one index per declared level.
        if (ia.object == .index_access) {
            var levels: u32 = 1;
            var root = ia.object;
            while (root == .index_access) {
                levels += 1;
                root = root.index_access.object;
            }
            const nested_base = switch (root) {
                .property_access => |pa| pa,
                else => return null,
            };
            if (!std.mem.eql(u8, nested_base.object, "this")) return null;
            if (env.lookup(nested_base.property) != null) return null;
            if ((self.prop_array_depths.get(nested_base.property) orelse 2) != levels) return null;
            return self.prop_leaf_types.get(nested_base.property);
        }
        const base = switch (ia.object) {
            .property_access => |pa| pa,
            else => return null,
        };
        if (!std.mem.eql(u8, base.object, "this")) return null;
        if (env.lookup(base.property) != null) return null;
        return self.prop_elem_types.get(base.property);
    }

    fn checkBinaryExpr(self: *TypeChecker, bin: *types.BinaryOp, env: *TypeEnv) RunarType {
        const left_type = self.inferOperandType(bin.left, env);
        const right_type = self.inferOperandType(bin.right, env);

        // D12 FE-F1: the operators whose opcode depends on the operand family
        // record the family the TYPE CHECKER resolved; ANF lowering reads it
        // and nothing else. `+` and `& | ^` already refuse an operand that is
        // neither a byte string nor a number (below); equality accepted
        // `unknown`, so it is refused here rather than lowered as a guess.
        if (isTypedBinaryOp(bin.op)) {
            const lf = operandFamily(left_type);
            const rf = operandFamily(right_type);
            if (lf != null and rf != null and lf.? == rf.?) {
                bin.operand_type = lf.?;
            } else if ((lf == null or rf == null) and (bin.op == .eq or bin.op == .neq)) {
                self.addErrorAt(bin.loc orelse self.current_stmt_loc, UNRESOLVED_OPERAND_TYPES_FMT, .{
                    bin.op.toTsString(), tsTypeName(left_type), tsTypeName(right_type),
                });
            }
        }

        switch (bin.op) {
            // ByteString concatenation: ByteString + ByteString -> ByteString
            .add => {
                if (isByteFamily(left_type) and isByteFamily(right_type)) return .byte_string;
                if (!isBigintFamily(left_type))
                    self.addErrorAt(operandLoc(bin.left, bin.left_loc), "left operand of '+' must be bigint, got '{s}'", .{types.runarTypeToString(left_type)});
                if (!isBigintFamily(right_type))
                    self.addErrorAt(operandLoc(bin.right, bin.right_loc), "right operand of '+' must be bigint, got '{s}'", .{types.runarTypeToString(right_type)});
                return .bigint;
            },
            // Arithmetic
            .sub, .mul, .div, .mod => {
                const op_str = bin.op.toTsString();
                if (!isBigintFamily(left_type))
                    self.addErrorAt(operandLoc(bin.left, bin.left_loc), "left operand of '{s}' must be bigint, got '{s}'", .{ op_str, types.runarTypeToString(left_type) });
                if (!isBigintFamily(right_type))
                    self.addErrorAt(operandLoc(bin.right, bin.right_loc), "right operand of '{s}' must be bigint, got '{s}'", .{ op_str, types.runarTypeToString(right_type) });
                return .bigint;
            },
            // Comparison
            .lt, .lte, .gt, .gte => {
                const op_str = bin.op.toTsString();
                if (!isBigintFamily(left_type))
                    self.addErrorAt(operandLoc(bin.left, bin.left_loc), "left operand of '{s}' must be bigint, got '{s}'", .{ op_str, types.runarTypeToString(left_type) });
                if (!isBigintFamily(right_type))
                    self.addErrorAt(operandLoc(bin.right, bin.right_loc), "right operand of '{s}' must be bigint, got '{s}'", .{ op_str, types.runarTypeToString(right_type) });
                return .boolean;
            },
            // Equality
            .eq, .neq => {
                // Exactly the reference tier's rule: each side is tried as a
                // subtype of the other, and nothing else. The both-in-family
                // clauses that used to sit here were a copy of what
                // `isSubtype` already does (N-104) — four of the seven tiers
                // needed the copy because their `isSubtype` lacked the
                // clauses; none of them do now, and a second copy of the
                // lattice is a second thing to drift.
                const compatible = isSubtype(left_type, right_type) or
                    isSubtype(right_type, left_type);
                if (!compatible and left_type != .unknown and right_type != .unknown) {
                    self.addErrorAt(bin.loc, "cannot compare '{s}' and '{s}' with '{s}'", .{
                        types.runarTypeToString(left_type),
                        types.runarTypeToString(right_type),
                        bin.op.toTsString(),
                    });
                }
                return .boolean;
            },
            // Logical
            .and_op, .or_op => {
                const op_str = bin.op.toTsString();
                if (left_type != .boolean and left_type != .unknown)
                    self.addErrorAt(operandLoc(bin.left, bin.left_loc), "left operand of '{s}' must be boolean, got '{s}'", .{ op_str, types.runarTypeToString(left_type) });
                if (right_type != .boolean and right_type != .unknown)
                    self.addErrorAt(operandLoc(bin.right, bin.right_loc), "right operand of '{s}' must be boolean, got '{s}'", .{ op_str, types.runarTypeToString(right_type) });
                return .boolean;
            },
            // Shifts
            .lshift, .rshift => {
                const op_str = bin.op.toTsString();
                if (!isBigintFamily(left_type))
                    self.addErrorAt(operandLoc(bin.left, bin.left_loc), "left operand of '{s}' must be bigint, got '{s}'", .{ op_str, types.runarTypeToString(left_type) });
                if (!isBigintFamily(right_type))
                    self.addErrorAt(operandLoc(bin.right, bin.right_loc), "right operand of '{s}' must be bigint, got '{s}'", .{ op_str, types.runarTypeToString(right_type) });
                return .bigint;
            },
            // Bitwise: bigint x bigint -> bigint, or ByteString x ByteString -> ByteString
            .bitand, .bitor, .bitxor => {
                if (isByteFamily(left_type) and isByteFamily(right_type)) return .byte_string;
                const op_str = bin.op.toTsString();
                if (!isBigintFamily(left_type))
                    self.addErrorAt(operandLoc(bin.left, bin.left_loc), "left operand of '{s}' must be bigint or ByteString, got '{s}'", .{ op_str, types.runarTypeToString(left_type) });
                if (!isBigintFamily(right_type))
                    self.addErrorAt(operandLoc(bin.right, bin.right_loc), "right operand of '{s}' must be bigint or ByteString, got '{s}'", .{ op_str, types.runarTypeToString(right_type) });
                return .bigint;
            },
        }
    }

    // ------------------------------------------------------------------
    // Unary expression type checking
    // ------------------------------------------------------------------

    fn checkUnaryExpr(self: *TypeChecker, un: *types.UnaryOp, env: *TypeEnv) RunarType {
        const operand_type = self.inferExprType(un.operand, env);

        return switch (un.op) {
            .not => {
                if (operand_type != .boolean and operand_type != .unknown) {
                    self.addErrorAt(un.location, "operand of '!' must be boolean, got '{s}'", .{types.runarTypeToString(operand_type)});
                }
                return .boolean;
            },
            .negate => {
                if (!isBigintFamily(operand_type)) {
                    self.addErrorAt(un.location, "operand of unary '-' must be bigint, got '{s}'", .{types.runarTypeToString(operand_type)});
                }
                return .bigint;
            },
            .bitnot => {
                // D12 FE-F1: see checkBinaryExpr.
                if (isByteFamily(operand_type)) {
                    un.operand_type = .bytes;
                    return .byte_string;
                }
                if (isBigintFamily(operand_type)) un.operand_type = .numeric;
                if (!isBigintFamily(operand_type)) {
                    self.addErrorAt(un.location, "operand of '~' must be bigint or ByteString, got '{s}'", .{types.runarTypeToString(operand_type)});
                }
                return .bigint;
            },
        };
    }

    // ------------------------------------------------------------------
    // Call expression type checking (direct calls)
    // ------------------------------------------------------------------

    fn refuseSuperInMethod(self: *TypeChecker) void {
        const m = self.current_method orelse return;
        self.addError("super() is only valid in a constructor; method '{s}' calls it. In a method its arguments " ++
            "would be evaluated and dropped. Remove the call", .{m.name});
    }

    fn checkCallExpr(self: *TypeChecker, call: *const types.CallExpr, env: *TypeEnv) RunarType {
        const name = call.callee;

        // super() call
        if (std.mem.eql(u8, name, "super")) {
            self.refuseSuperInMethod();
            for (call.args) |arg| _ = self.inferExprType(arg, env);
            return .void;
        }

        // asm() compile-time intrinsic — the parser has already rewritten
        // any { body, in_arity?, out_arity? } object-literal argument into
        // three positional args. The statement form returns void; the
        // expression form asm<T>({...}) carries the captured return type on
        // CallExpr.asm_return_type and produces a value of that type.
        if (std.mem.eql(u8, name, "asm")) {
            for (call.args) |arg| _ = self.inferExprType(arg, env);
            if (call.asm_return_type.len > 0) {
                if (std.mem.eql(u8, call.asm_return_type, "bigint")) return .bigint;
                if (std.mem.eql(u8, call.asm_return_type, "boolean")) return .boolean;
                if (std.mem.eql(u8, call.asm_return_type, "ByteString")) return .byte_string;
            }
            return .void;
        }

        // F-0029: a bare call that lowering would hand to a private method named
        // exactly like a built-in (same argument count, not an intrinsic
        // lowering takes first) would replace the built-in, so refuse it. A count
        // mismatch is refused below or by R-189 in lowering; `this.f(...)` names the
        // own method and stays legal.
        if (builtin_arity.isBuiltinName(name) and !locktime_domain.lowersAsIntrinsic(name, call.args)) {
            for (self.contract.methods) |m| {
                if (m.is_public or !std.mem.eql(u8, m.name, name) or m.params.len != call.args.len) continue;
                self.addError("Private method '{s}' is named like a built-in function, so the call to '{s}' is ambiguous; rename the method.", .{ name, name });
                break;
            }
        }

        // Builtin function
        if (builtin_functions.get(name)) |func_sig| {
            return self.checkCallArgs(name, func_sig, call.args, call.arg_locs, env);
        }

        // Known contract method
        if (self.methodSig(name)) |method_sig| {
            return self.checkCallArgs(name, method_sig, call.args, call.arg_locs, env);
        }

        // Local variable (callable) -- F-208: Rúnar has no first-class
        // functions, so a bound local can never be called. This used to
        // return .unknown with no diagnostic, silently accepting
        // `const f: bigint = a; const r = f(a, a, a);`.
        if (env.lookup(name) != null) {
            self.addError("local variable '{s}' is not callable -- Runar has no first-class functions; only built-in functions and contract methods can be called", .{name});
            for (call.args) |arg| _ = self.inferExprType(arg, env);
            return .unknown;
        }

        self.addError("unknown function '{s}' -- only Runar built-in functions and contract methods are allowed", .{name});
        for (call.args) |arg| _ = self.inferExprType(arg, env);
        return .unknown;
    }

    // ------------------------------------------------------------------
    // Method call expression type checking (this.method() etc.)
    // ------------------------------------------------------------------

    /// Type-check the arguments of the three output intrinsics --
    /// `this.addOutput` / `this.addRawOutput` / `this.addDataOutput` -- and
    /// return their result type.
    ///
    /// N-098: the first argument is the output's SATOSHI AMOUNT, and this tier
    /// used to accept any type there. That is not a missing lint.
    /// `lowerAddOutput` prepends the operand as `OP_8 OP_NUM2BIN`, so a
    /// ByteString in that slot is reinterpreted as a script number with no
    /// conversion and becomes the amount the covenant commits to:
    /// `blob: ByteString` and `blob: bigint` compiled to the SAME script, byte
    /// for byte. On the real @bsv/sdk Spend engine with `blob = 0x2a` only a
    /// 42-satoshi continuation validates, and blobs wider than 8 bytes abort at
    /// OP_NUM2BIN, making the UTXO unspendable.
    ///
    /// Ported from the TypeScript reference, wording included. Deliberately the
    /// FIRST argument only: TS also checks arity, the state-value types and the
    /// scriptBytes argument, and none of those are this finding.
    ///
    /// N-105: the SECOND argument of addRawOutput / addDataOutput is the
    /// created output's LOCKING SCRIPT, and this tier used to accept any type
    /// there too. lowerAddRawOutput takes OP_SIZE of the operand,
    /// varint-prefixes it and concatenates it after the amount — no conversion
    /// — so `n: bigint` and `n: ByteString` compiled to the SAME script, byte
    /// for byte. A script number on the stack is its minimal little-endian
    /// encoding, so the covenant commits to an output whose locking script IS
    /// those bytes. Executed on the real @bsv/sdk Spend engine against the
    /// exact opcode window this tier emits: n=0 gives an EMPTY locking script,
    /// n=81 gives OP_1 and n=118 gives OP_DUP — all three anyone-can-spend —
    /// while n=1000 gives 0xe8 0x03, an invalid opcode, and the output is
    /// unspendable.
    ///
    /// `unknown` is escaped exactly as TS escapes `<unknown>` -- a private
    /// helper's declared return type is discarded at parse time in every tier,
    /// so `this.sats()` infers as `unknown` and must keep compiling.
    fn checkOutputIntrinsicArgs(
        self: *TypeChecker,
        name: []const u8,
        args: []const types.Expression,
        arg_locs: []const ?types.SourceLocation,
        env: *TypeEnv,
    ) RunarType {
        // N-105: all three intrinsics build an OUTPUT, and an output only
        // exists in a stateful contract. TS refuses the call outright and
        // checks nothing else, so the early return is part of the ported
        // behaviour. This tier used to report its own wording here and then
        // carry on checking; it now matches the reference on both counts.
        if (self.contract.parent_class != .stateful_smart_contract) {
            self.addError("{s}() is only available in StatefulSmartContract", .{name});
            return .void;
        }

        if (std.mem.eql(u8, name, "addOutput")) {
            // The surface form `this.addOutput(satoshis, .{ v1, v2, ... })` that
            // Zig and Move tuple syntax produce carries the state values in a
            // trailing array literal. lowerAddOutputArgs unwraps it the same
            // way, so the arity checked here is the arity codegen will see.
            const state_args: []const Expression = blk: {
                if (args.len == 2) switch (args[1]) {
                    .array_literal => |elems| break :blk elems,
                    else => {},
                };
                break :blk if (args.len > 1) args[1..] else &.{};
            };

            // N-107: count the state slots the continuation will actually
            // carry, not the DECLARED mutable properties. expand_fixed_arrays
            // runs right after this pass and splits `board: FixedArray<bigint,
            // 3>` into `board__0 .. board__2`, so a contract declaring `board`
            // and `n` emits FOUR state values. addOutput is positional against
            // the emitted values, which is why the declared count answers the
            // wrong question.
            //
            // This used to be `const shape_checkable = !has_fixed_array_state`:
            // the rule was scoped OUT of every contract with FixedArray state,
            // because porting it verbatim would have rejected Boardy (in
            // compilers/python/tests/test_r025_expand_fixed_arrays_field_preservation.py)
            // the way the reference tier did. The cost of that opt-out was
            // silent: a wrong-arity addOutput on a FixedArray contract was
            // ACCEPTED here and emitted a state continuation that disagreed
            // with the contract's own state. Gate:
            // conformance/negatives/N26-addoutput-arity-fixedarray.
            var slots: std.ArrayListUnmanaged(StateSlot) = .empty;
            var slot_names: std.ArrayListUnmanaged([]u8) = .empty;
            defer {
                for (slot_names.items) |n| self.allocator.free(n);
                slot_names.deinit(self.allocator);
                slots.deinit(self.allocator);
            }
            self.collectStateSlots(&slots, &slot_names);
            const mutable_count = slots.items.len;
            const expected = 1 + mutable_count;
            const got = if (args.len == 0) @as(usize, 0) else 1 + state_args.len;
            if (got != expected) {
                self.addError(
                    "addOutput() expects {d} argument(s): satoshis + {d} state value(s), got {d}",
                    .{ expected, mutable_count, got },
                );
            }
            if (args.len >= 1) {
                const sat_type = self.inferExprType(args[0], env);
                if (!isBigintFamily(sat_type) and sat_type != .unknown) {
                    self.addErrorAt(
                        self.argErrorLoc(arg_locs, args, 0),
                        "addOutput() first argument (satoshis) must be bigint, got '{s}'",
                        .{types.runarTypeToString(sat_type)},
                    );
                }
            }
            // Walk the emitted state slots in declaration order alongside the
            // state values. Every state value is inferred, surplus ones
            // included, so a type error inside one is not swallowed by the
            // arity diagnostic.
            for (state_args, 0..) |arg, i| {
                const arg_type = self.inferExprType(arg, env);
                if (i >= slots.items.len) continue;
                const slot = slots.items[i];
                // `.unknown` marks a slot whose scalar type is not a Rúnar
                // type (every nested FixedArray leaf carries the
                // parser-recorded `fixed_array_leaf`, F-0467 / F-0210). The
                // ARITY is still checked for those slots — that is the part
                // that decides how many values the continuation commits to —
                // and only the per-slot type check is skipped, deliberately,
                // rather than guessed.
                if (slot.type_info == .unknown) continue;
                if (!isSubtype(arg_type, slot.type_info) and arg_type != .unknown) {
                    // The tuple form's elements carry no recorded positions.
                    const state_is_tail = args.len != 2 or args[1] != .array_literal;
                    self.addErrorAt(
                        if (state_is_tail) self.argErrorLoc(arg_locs, args, i + 1) else self.current_stmt_loc,
                        "addOutput() argument {d} ({s}) must be '{s}', got '{s}'",
                        .{
                            i + 2,
                            slot.name,
                            types.runarTypeToString(slot.type_info),
                            types.runarTypeToString(arg_type),
                        },
                    );
                }
            }
            return .void;
        }

        // addRawOutput / addDataOutput — (satoshis, scriptBytes).
        if (args.len != 2) {
            self.addError(
                "{s}() expects 2 arguments (satoshis, scriptBytes), got {d}",
                .{ name, args.len },
            );
        }
        if (args.len >= 1) {
            const sat_type = self.inferExprType(args[0], env);
            if (!isBigintFamily(sat_type) and sat_type != .unknown) {
                self.addErrorAt(
                    self.argErrorLoc(arg_locs, args, 0),
                    "{s}() first argument (satoshis) must be bigint, got '{s}'",
                    .{ name, types.runarTypeToString(sat_type) },
                );
            }
        }
        if (args.len >= 2) {
            // TS uses isSubtype against ByteString, not equality, so every
            // ByteString subtype (PubKey, Ripemd160, Sig, ...) stays accepted.
            const script_type = self.inferExprType(args[1], env);
            if (!isSubtype(script_type, .byte_string) and script_type != .unknown) {
                self.addErrorAt(
                    self.argErrorLoc(arg_locs, args, 1),
                    "{s}() second argument (scriptBytes) must be ByteString, got '{s}'",
                    .{ name, types.runarTypeToString(script_type) },
                );
            }
        }
        return .void;
    }

    /// N-453: `args` without the bare identifiers that name a StatefulContext
    /// parameter of the method being checked. The handle is elided from every
    /// method's parameter list (method_sigs), so a `self.helper(ctx, ...)`
    /// call drops it too and the arities line up. Returns `args` itself when
    /// there is nothing to drop; otherwise the caller frees the result.
    ///
    /// N-472: when `arg_locs` lines up with `args`, the dropped arguments'
    /// locations are dropped with them (`dropped_locs` is then a fresh slice
    /// the caller frees too), so the locations of the arguments that remain
    /// keep their indices instead of all being lost.
    fn withoutStatefulContextArgs(
        self: *TypeChecker,
        args: []const Expression,
        arg_locs: []const ?types.SourceLocation,
        dropped_locs: *[]const ?types.SourceLocation,
    ) Allocator.Error![]const Expression {
        dropped_locs.* = arg_locs;
        var drop: usize = 0;
        for (args) |arg| {
            if (arg == .identifier and self.stateful_ctx_params.get(arg.identifier) != null) drop += 1;
        }
        if (drop == 0) return args;
        const out = try self.allocator.alloc(Expression, args.len - drop);
        errdefer self.allocator.free(out);
        const locs_aligned = arg_locs.len == args.len;
        const out_locs: []?types.SourceLocation = if (locs_aligned) try self.allocator.alloc(?types.SourceLocation, args.len - drop) else &.{};
        var n: usize = 0;
        for (args, 0..) |arg, i| {
            if (arg == .identifier and self.stateful_ctx_params.get(arg.identifier) != null) continue;
            out[n] = arg;
            if (locs_aligned) out_locs[n] = arg_locs[i];
            n += 1;
        }
        dropped_locs.* = out_locs;
        return out;
    }

    fn checkMethodCallExpr(self: *TypeChecker, mc: *const types.MethodCall, env: *TypeEnv) RunarType {
        const is_this = std.mem.eql(u8, mc.object, "this");
        const is_stateful_ctx = self.stateful_ctx_params.get(mc.object) != null;

        if (is_this or is_stateful_ctx) {
            if (std.mem.eql(u8, mc.method, "getStateScript")) {
                // R-173: the builtin takes none — it returns the contract's own
                // state script, a property of the contract rather than of
                // anything a caller could pass. Five tiers used to accept
                // arguments and DISCARD them, emitting hex byte-identical to
                // the zero-argument spelling, so an author who believed the
                // arguments meant something got a script that ignored them with
                // no diagnostic. Message is the reference tier's.
                if (mc.args.len != 0) {
                    self.addError("getStateScript() takes no arguments", .{});
                }
                return .byte_string;
            }
            if (std.mem.eql(u8, mc.method, "addOutput")) {
                return self.checkOutputIntrinsicArgs("addOutput", mc.args, mc.arg_locs, env);
            }
            if (std.mem.eql(u8, mc.method, "addRawOutput")) {
                return self.checkOutputIntrinsicArgs("addRawOutput", mc.args, mc.arg_locs, env);
            }
            if (std.mem.eql(u8, mc.method, "addDataOutput")) {
                return self.checkOutputIntrinsicArgs("addDataOutput", mc.args, mc.arg_locs, env);
            }
            // F-0637: a StatefulContext handle exposes only the intrinsics
            // above (and `txPreimage`, a property access). `ctx.<method>()`
            // on anything else, a contract method included, is refused as
            // the six other tiers refuse it ("unknown function
            // 'ctx.bump'"); it used to type-check as a contract call that
            // lowering cannot handle (SilentOpZeroRefused) and that the
            // recursion check never saw.
            if (!is_this) {
                self.addError("unknown function '{s}.{s}' -- only Runar built-in functions and contract methods are allowed", .{ mc.object, mc.method });
                for (mc.args) |arg| _ = self.inferExprType(arg, env);
                return .unknown;
            }
            if (self.methodSig(mc.method)) |method_sig| {
                if (is_this) {
                    var arg_locs: []const ?types.SourceLocation = &.{};
                    const args = self.withoutStatefulContextArgs(mc.args, mc.arg_locs, &arg_locs) catch {
                        self.addError("out of memory checking call to '{s}'", .{mc.method});
                        return .unknown;
                    };
                    defer if (args.ptr != mc.args.ptr) {
                        self.allocator.free(args);
                        if (arg_locs.ptr != mc.arg_locs.ptr and arg_locs.len > 0) self.allocator.free(arg_locs);
                    };
                    return self.checkCallArgs(mc.method, method_sig, args, arg_locs, env);
                }
                return self.checkCallArgs(mc.method, method_sig, mc.args, mc.arg_locs, env);
            }
            self.addError("unknown method '{s}.{s}' -- only Runar built-in methods and contract methods are allowed", .{ mc.object, mc.method });
            for (mc.args) |arg| _ = self.inferExprType(arg, env);
            return .unknown;
        }

        // `super().__init__(...)` on `.runar.py`
        if (self.current_method != null and std.mem.eql(u8, mc.object, "super") and std.mem.eql(u8, mc.method, "constructor")) {
            self.refuseSuperInMethod();
            for (mc.args) |arg| _ = self.inferExprType(arg, env);
            return .void;
        }

        // Not this.method — reject
        self.addError("unknown function '{s}.{s}' -- only Runar built-in functions and contract methods are allowed", .{ mc.object, mc.method });
        for (mc.args) |arg| _ = self.inferExprType(arg, env);
        return .unknown;
    }

    // ------------------------------------------------------------------
    // Argument checking
    // ------------------------------------------------------------------

    fn checkCallArgs(self: *TypeChecker, func_name: []const u8, func_sig: FuncSig, args: []const Expression, arg_locs: []const ?types.SourceLocation, env: *TypeEnv) RunarType {
        // assert: 1-2 args special case
        if (std.mem.eql(u8, func_name, "assert")) {
            if (args.len < 1 or args.len > 2) {
                self.addError("assert() expects 1 or 2 arguments, got {d}", .{args.len});
            }
            if (args.len >= 1) {
                const cond_type = self.inferExprType(args[0], env);
                if (cond_type != .boolean and cond_type != .unknown) {
                    self.addError("assert() condition must be boolean, got '{s}'", .{types.runarTypeToString(cond_type)});
                }
            }
            if (args.len >= 2) {
                _ = self.inferExprType(args[1], env);
                // F-0484: the message is not compiled, so a check written here would be lost.
                if (args[1] != .literal_bytes) self.addError("assert() message must be a string literal", .{});
            }
            return func_sig.return_type;
        }

        // checkMultiSig special case: arity 2, with arrays of Sig and
        // PubKey. An argument's type is its array type, whether it is written
        // here or bound to a local first. A FixedArray property is refused
        // here: this tier does not type its element.
        if (std.mem.eql(u8, func_name, "checkMultiSig")) {
            if (args.len != 2) {
                self.addError("checkMultiSig() expects 2 arguments, got {d}", .{args.len});
                for (args) |arg| _ = self.inferExprType(arg, env);
                self.checkAffineConsumption(func_name, args, arg_locs, env);
                return func_sig.return_type;
            }
            const expected: [2]RunarType = .{ .sig, .pub_key };
            for (args, 0..) |arg, i| {
                const arg_type = self.inferExprType(arg, env);
                const want = RunarType.arrayOf(expected[i]);
                if (arg_type == .fixed_array or !isSubtype(arg_type, want)) {
                    self.addError(
                        "argument {d} of checkMultiSig(): expected '{s}', got '{s}'",
                        .{ i + 1, types.runarTypeToString(want), types.runarTypeToString(arg_type) },
                    );
                }
            }
            self.checkAffineConsumption(func_name, args, arg_locs, env);
            return func_sig.return_type;
        }

        // extractPrevOutputScript / requireOutputP2PKH — the index arg MUST
        // be a compile-time integer literal so the ANF lowering can derive a
        // stable auto-injected witness-param name (extractPrevOutputScript) or
        // a constant byte offset (requireOutputP2PKH).
        if (std.mem.eql(u8, func_name, "extractPrevOutputScript") or
            std.mem.eql(u8, func_name, "requireOutputP2PKH"))
        {
            if (args.len >= 1) {
                // Accept `-N` (UnaryOp negate over literal_int) so the bounds
                // check below produces a clear "must be >= 0" rather than the
                // misleading "must be an integer literal" message.
                var idx_lit: ?i64 = null;
                switch (args[0]) {
                    .literal_int => |v| idx_lit = v,
                    .unary_op => |u| {
                        if (u.op == .negate) {
                            switch (u.operand) {
                                // N-060: this arm exists ONLY to reach the
                                // "must be >= 0" message below, so it must
                                // surrender anything that is not actually
                                // negative (`v > 0` is `-v < 0`, and it also
                                // dodges negating minInt). `-0` negates to 0
                                // and would sail past that bound check, but
                                // ANF lowering matches on a bare .literal_int:
                                // on a .unary_op it falls through to
                                // `load_const ""` and the covenant the
                                // intrinsic was supposed to install is
                                // silently absent. Leave idx_lit null so the
                                // non-literal-index diagnostic fires instead.
                                .literal_int => |v| {
                                    if (v > 0) idx_lit = -v;
                                },
                                else => {},
                            }
                        }
                    },
                    else => {},
                }
                if (idx_lit) |idx| {
                    // R-2: bound the index literal. For requireOutputP2PKH, the
                    // emitted Stack-IR computes byte-offset = idx * 34; require
                    // 0 <= idx <= 1000 to keep the offset well under script-int
                    // max and to reject obvious nonsense (e.g. negative or
                    // astronomically large).
                    if (idx < 0) {
                        self.addError("{s}() argument 1 (index) must be >= 0; got {d}", .{ func_name, idx });
                    }
                    if (std.mem.eql(u8, func_name, "requireOutputP2PKH") and idx > 0) {
                        self.addError("requireOutputP2PKH() argument 1 (outputIndex) must be 0 in v1; got {d}. The emitted Stack-IR reads output i at byte offset i*34, but Bitcoin outputs are variable length, so for i > 0 that offset is not an output boundary: an attacker sizes output 0 freely and places the expected 34 P2PKH bytes inside its OP_RETURN payload, leaving the transaction's real output i to pay whoever they like. Offset 0 IS a boundary, so index 0 is sound; other indexes need a CompactSize walk the v1 codegen does not emit", .{idx});
                    }
                } else {
                    self.addError("{s}() argument 1 (index) must be an integer literal", .{func_name});
                }
            }
        }

        // extractPrevOutputScript variable-arity special case (2-arg full-hash
        // or 3-arg prefix-hash form, BSVM Phase 13 Crit-2). Validates types +
        // literal-only on the optional prefixLen, then returns the signature's
        // return type to bypass the standard arg-count check below (which would
        // reject the 3-arg form against the 2-arg sig table entry).
        if (std.mem.eql(u8, func_name, "extractPrevOutputScript")) {
            if (args.len != 2 and args.len != 3) {
                self.addError("extractPrevOutputScript() expects 2 or 3 arguments, got {d}", .{args.len});
            }
            if (args.len >= 2) {
                const arg_type = self.inferExprType(args[1], env);
                if (!isSubtype(arg_type, .byte_string) and arg_type != .unknown) {
                    self.addError("argument 2 of extractPrevOutputScript(): expected 'ByteString', got '{s}'", .{types.runarTypeToString(arg_type)});
                }
            }
            if (args.len == 3) {
                switch (args[2]) {
                    .literal_int => |n| {
                        // R-4: bound the prefixLen literal. The intrinsic hashes
                        // substr(witness, 0, prefixLen) and compares against a
                        // 32-byte SHA-256 hash. prefixLen < 32 is suspicious (the
                        // prefix bytes don't even cover a hash-sized chunk).
                        // prefixLen > 4 MiB exceeds MAX_SCRIPT_BYTES — wouldn't
                        // fit in a legal Bitcoin Script anyway.
                        if (n < 32) {
                            self.addError("extractPrevOutputScript() argument 3 (prefixLen) must be >= 32 (the hash assertion compares a 32-byte SHA-256); got {d}", .{n});
                        }
                        if (n > 4 * 1024 * 1024) {
                            self.addError("extractPrevOutputScript() argument 3 (prefixLen) must be <= MAX_SCRIPT_BYTES (4 MiB); got {d}", .{n});
                        }
                    },
                    else => self.addError("extractPrevOutputScript() argument 3 (prefixLen) must be an integer literal when supplied", .{}),
                }
                _ = self.inferExprType(args[2], env);
            }
            self.checkAffineConsumption(func_name, args, arg_locs, env);
            return func_sig.return_type;
        }

        // requireOutputP2PKH, currentBlockHeight and continuationAmount need
        // the auto-injected txPreimage / _newAmount — only available in
        // StatefulSmartContract methods.
        if (std.mem.eql(u8, func_name, "requireOutputP2PKH") or
            std.mem.eql(u8, func_name, "currentBlockHeight") or
            std.mem.eql(u8, func_name, "continuationAmount"))
        {
            if (self.contract.parent_class != .stateful_smart_contract) {
                self.addError("{s}() is only available in StatefulSmartContract methods", .{func_name});
            }
        }

        // F-265: substr(witness, start, len) lowers to a raw OP_SPLIT
        // argument. A literal negative start used to type-check as plain
        // 'bigint' (the standard subtype loop below never inspects a
        // literal's VALUE) and compile to a script that aborts at runtime
        // -- `-5n` minimal-encodes to `<85>`, which OP_SPLIT rejects. Catch
        // the literal case (bare or unary-negated literal_int) at compile
        // time, mirroring the extractPrevOutputScript/requireOutputP2PKH
        // "must be >= 0" pattern above. A non-literal start (a variable or
        // computed expression) has no static value to check and is
        // unaffected.
        if (std.mem.eql(u8, func_name, "substr") and args.len >= 2) {
            var start_lit: ?i64 = null;
            switch (args[1]) {
                .literal_int => |v| start_lit = v,
                .unary_op => |u| {
                    if (u.op == .negate) {
                        switch (u.operand) {
                            // Mirrors the extractPrevOutputScript/
                            // requireOutputP2PKH guard above: `v > 0` is
                            // `-v < 0` and also dodges negating minInt.
                            .literal_int => |v| {
                                if (v > 0) start_lit = -v;
                            },
                            else => {},
                        }
                    }
                },
                else => {},
            }
            if (start_lit) |start| {
                if (start < 0) {
                    self.addError("substr() argument 2 (start) must be >= 0; got {d}", .{start});
                }
            }
        }

        // Standard arity check
        if (args.len != func_sig.params.len) {
            self.addError("{s}() expects {d} argument(s), got {d}", .{ func_name, func_sig.params.len, args.len });
        }

        const count = @min(args.len, func_sig.params.len);
        for (0..count) |i| {
            const arg_type = self.inferExprType(args[i], env);
            const expected = func_sig.params[i];
            if (!isSubtype(arg_type, expected) and arg_type != .unknown) {
                self.addError("argument {d} of {s}(): expected '{s}', got '{s}'", .{
                    i + 1,
                    func_name,
                    types.runarTypeToString(expected),
                    types.runarTypeToString(arg_type),
                });
            }
        }

        // Type-check extra args beyond expected arity
        for (count..args.len) |i| _ = self.inferExprType(args[i], env);

        self.checkAffineConsumption(func_name, args, arg_locs, env);
        return func_sig.return_type;
    }

    // ------------------------------------------------------------------
    // Affine consumption
    // ------------------------------------------------------------------

    /// Track consumption by *origin*, not variable name, so aliases
    /// (`const again = sig`) and property accesses (`this.sig`)
    /// cannot launder a double-consumption past the affine check.
    /// 2026-04-30 audit finding F6.
    fn checkAffineConsumption(self: *TypeChecker, func_name: []const u8, args: []const Expression, arg_locs: []const ?types.SourceLocation, env: *TypeEnv) void {
        if (self.skip_affine) return;
        var consumed_props: []const []u8 = &.{};
        const indices = consumedIndices(func_name) orelse blk: {
            // N-109: a call to a contract method consumes the arguments at
            // the parameter positions that method consumes.
            if (builtin_functions.get(func_name) != null) return;
            if (self.method_sigs.get(func_name) == null) return;
            const summary = self.consumed_params orelse s: {
                const computed = consumedParamSummary(self.allocator, self.contract) catch {
                    self.addError("out of memory computing affine consumption of helper '{s}'", .{func_name});
                    return;
                };
                self.consumed_params = computed;
                self.owns_consumed_params = true;
                break :s computed;
            };
            const mc = summary.get(func_name) orelse return;
            consumed_props = mc.props;
            break :blk mc.params;
        };

        for (indices) |param_index| {
            if (param_index >= args.len) continue;

            const arg = args[param_index];
            // F-0129: every affine origin the argument carries is consumed
            // -- each element of an array literal (`checkMultiSig([sig,
            // sig], ..)`), an upcast alias, `toByteString(sig)`, either arm
            // of a ternary.
            var origins: std.ArrayListUnmanaged([]const u8) = .empty;
            defer origins.deinit(self.allocator);
            self.affineOriginsOfExpr(arg, env, &origins) catch {
                self.addError("out of memory checking affine consumption in '{s}'", .{func_name});
                return;
            };
            for (origins.items) |origin| {
                // Diagnostic label (source-form) — derived inline from
                // the arg shape so we don't have to allocate.
                const consumed = (self.consumed_values.get(origin) orelse false) or
                    self.consumedPerLoopIteration(origin, env);
                if (consumed) {
                    const at = argLoc(arg_locs, args, param_index);
                    switch (arg) {
                        .identifier => |name| self.addErrorAt(at, "affine value '{s}' has already been consumed", .{name}),
                        .property_access => |pa| self.addErrorAt(at, "affine value 'this.{s}' has already been consumed", .{pa.property}),
                        else => if (std.mem.startsWith(u8, origin, "prop:"))
                            self.addErrorAt(at, "affine value 'this.{s}' has already been consumed", .{origin["prop:".len..]})
                        else
                            self.addErrorAt(at, "affine value '{s}' has already been consumed", .{origin}),
                    }
                    continue;
                }
                self.consumed_values.put(self.allocator, origin, true) catch {};
            }
        }

        // N-288: the call also consumes every property the method consumes.
        // The key is re-resolved to this checker's own `prop_origin_keys`
        // entry so `consumed_values` never borrows a summary-owned string.
        for (consumed_props) |summary_key| {
            const prop_name = summary_key["prop:".len..];
            const origin = self.prop_origin_keys.get(prop_name) orelse continue;
            const consumed = (self.consumed_values.get(origin) orelse false) or
                self.consumedPerLoopIteration(origin, env);
            if (consumed) {
                self.addErrorAt(self.argErrorLoc(arg_locs, args, 0), "affine value 'this.{s}' has already been consumed", .{prop_name});
                continue;
            }
            self.consumed_values.put(self.allocator, origin, true) catch {};
        }
    }

    /// F-110: true when `origin` is bound outside the innermost enclosing loop
    /// that may run two or more times, so this one syntactic consumption is
    /// executed once per iteration — a double use. A property, or a name the
    /// env does not bind (a bare-identifier property), is always outside.
    fn consumedPerLoopIteration(self: *TypeChecker, origin: []const u8, env: *TypeEnv) bool {
        const n = self.repeating_loop_scopes.items.len;
        if (n == 0) return false;
        const innermost = self.repeating_loop_scopes.items[n - 1];
        if (std.mem.startsWith(u8, origin, "prop:")) return true;
        const idx = env.scopeIndexOf(origin) orelse return true;
        return idx < innermost;
    }

    /// Compute the canonical origin key for affine tracking. Returns
    /// borrowed slices owned either by the AST (identifier names) or
    /// by `prop_origin_keys` (property accesses). Caller must not
    /// free the returned slice.
    fn affineOriginOfExpr(self: *TypeChecker, expr: Expression) ?[]const u8 {
        return switch (expr) {
            // Reached only for an identifier with no recorded alias
            // (F-0129: aliased identifiers resolve through
            // affineOriginsOfExpr first).
            .identifier => |name| if (self.affine_aliases.contains(name)) null else name,
            .property_access => |pa| self.prop_origin_keys.get(pa.property),
            else => null,
        };
    }

    /// F-0129: append to `out` the affine origin keys `expr` carries, one
    /// entry per affine value it can evaluate to (so a key may repeat):
    ///   - an aliased local: its recorded origins;
    ///   - an affine-typed identifier or property: its own origin;
    ///   - an array literal: its elements' origins, concatenated;
    ///   - a ternary: each origin at the larger of its counts in the two
    ///     arms (one arm runs, so `c ? sig : sig` carries `sig` once);
    ///   - `toByteString(x)`, an identity cast: x's origins.
    /// Anything else carries none. The keys are borrowed (AST names or
    /// `prop_origin_keys` entries). Mirrors affineOriginsOfExpr in the TS
    /// reference 03-typecheck.ts.
    fn affineOriginsOfExpr(self: *TypeChecker, expr: Expression, env: *TypeEnv, out: *std.ArrayListUnmanaged([]const u8)) error{OutOfMemory}!void {
        switch (expr) {
            .identifier => |name| {
                if (self.affine_aliases.get(name)) |aliased| {
                    try out.appendSlice(self.allocator, aliased);
                } else if (env.lookup(name)) |t| {
                    if (isAffineType(t)) try out.append(self.allocator, name);
                }
            },
            .property_access => |pa| {
                const t = self.prop_types.get(pa.property) orelse return;
                if (!isAffineType(t)) return;
                const key = self.prop_origin_keys.get(pa.property) orelse return;
                try out.append(self.allocator, key);
            },
            .array_literal => |elems| for (elems) |elem| try self.affineOriginsOfExpr(elem, env, out),
            .ternary => |t| {
                const base = out.items.len;
                try self.affineOriginsOfExpr(t.then_expr, env, out);
                var alternate: std.ArrayListUnmanaged([]const u8) = .empty;
                defer alternate.deinit(self.allocator);
                try self.affineOriginsOfExpr(t.else_expr, env, &alternate);
                for (alternate.items, 0..) |origin, i| {
                    // Visit each distinct origin once (its first occurrence).
                    if (countOrigin(alternate.items[0..i], origin) > 0) continue;
                    const want = countOrigin(alternate.items, origin);
                    var have = countOrigin(out.items[base..], origin);
                    while (have < want) : (have += 1) try out.append(self.allocator, origin);
                }
            },
            .call => |c| {
                if (std.mem.eql(u8, c.callee, "toByteString") and c.args.len == 1) {
                    try self.affineOriginsOfExpr(c.args[0], env, out);
                }
            },
            else => {},
        }
    }

    fn countOrigin(list: []const []const u8, origin: []const u8) usize {
        var n: usize = 0;
        for (list) |o| {
            if (std.mem.eql(u8, o, origin)) n += 1;
        }
        return n;
    }

    /// Free every alias slice and empty the map (F-0129: the values are
    /// owned).
    fn clearAffineAliases(self: *TypeChecker) void {
        var it = self.affine_aliases.valueIterator();
        while (it.next()) |v| self.allocator.free(v.*);
        self.affine_aliases.clearRetainingCapacity();
    }

    const AffineAliasMap = std.StringHashMapUnmanaged([]const []const u8);

    /// Free every value of an alias map and the map itself.
    fn freeAliasMap(allocator: Allocator, map: *AffineAliasMap) void {
        var it = map.valueIterator();
        while (it.next()) |v| allocator.free(v.*);
        map.deinit(allocator);
    }

    /// F-0129: aliases follow lexical scope. A deep copy of the alias map
    /// taken before a block is restored after it (`restoreAffineAliases`), so
    /// a same-named local in a sibling arm, or after the block, does not
    /// inherit an alias recorded inside it, and an enclosing alias is honoured
    /// again after an inner shadow. The copy owns its own value slices. On
    /// allocation failure the error is reported (the lineage would otherwise
    /// be lost silently) and null is returned.
    fn snapshotAffineAliases(self: *TypeChecker) ?AffineAliasMap {
        var copy: AffineAliasMap = .empty;
        var it = self.affine_aliases.iterator();
        while (it.next()) |entry| {
            const value = self.allocator.dupe([]const u8, entry.value_ptr.*) catch {
                freeAliasMap(self.allocator, &copy);
                self.addError("out of memory tracking affine aliases", .{});
                return null;
            };
            copy.put(self.allocator, entry.key_ptr.*, value) catch {
                self.allocator.free(value);
                freeAliasMap(self.allocator, &copy);
                self.addError("out of memory tracking affine aliases", .{});
                return null;
            };
        }
        return copy;
    }

    /// Replace the alias map with `saved` (taken by `snapshotAffineAliases`),
    /// freeing the current one.
    fn restoreAffineAliases(self: *TypeChecker, saved: AffineAliasMap) void {
        freeAliasMap(self.allocator, &self.affine_aliases);
        self.affine_aliases = saved;
    }

    /// Drop `name`'s alias, if any, freeing its value.
    fn removeAffineAlias(self: *TypeChecker, name: []const u8) void {
        if (self.affine_aliases.fetchRemove(name)) |kv| self.allocator.free(kv.value);
    }

    /// Helper used by const_decl / let_decl: when the new local's
    /// initializer carries affine origins (F-0129: whatever the local's
    /// declared type), or the local is affine-typed and its initializer
    /// has a traceable origin, record the alias so consumption checks
    /// resolve back to the origin.
    fn recordAffineAlias(self: *TypeChecker, name: []const u8, init_expr: Expression, decl_type: RunarType, env: *TypeEnv) void {
        var origins: std.ArrayListUnmanaged([]const u8) = .empty;
        defer origins.deinit(self.allocator);
        self.affineOriginsOfExpr(init_expr, env, &origins) catch return self.aliasOutOfMemory();
        if (origins.items.len == 0 and isAffineType(decl_type)) {
            if (self.affineOriginOfExpr(init_expr)) |origin| {
                origins.append(self.allocator, origin) catch return self.aliasOutOfMemory();
            }
        }
        // A local with no origins shadows any alias of the same name for the
        // rest of its scope; the enclosing scope's alias comes back when the
        // scope ends (see snapshotAffineAliases).
        if (origins.items.len == 0) return self.removeAffineAlias(name);
        const owned = self.allocator.dupe([]const u8, origins.items) catch return self.aliasOutOfMemory();
        const gop = self.affine_aliases.getOrPut(self.allocator, name) catch {
            self.allocator.free(owned);
            return self.aliasOutOfMemory();
        };
        if (gop.found_existing) self.allocator.free(gop.value_ptr.*);
        gop.value_ptr.* = owned;
    }

    /// Losing an alias would silently lose lineage, so an allocation failure
    /// while recording one is reported, not swallowed.
    fn aliasOutOfMemory(self: *TypeChecker) void {
        self.addError("out of memory tracking affine aliases", .{});
    }
};

// ============================================================================
// D12 FE-F1 / FE-F4 helpers
// ============================================================================

/// Inferred return types of undeclared private methods, by name (FE-F4).
const ReturnMemo = std.StringHashMapUnmanaged(RunarType);

/// D12 FE-F4: unify the types of a private method's `return` values (inferred
/// with the full environment). No value-returning `return` = void; values in
/// one family unify to that family; anything else is `.unknown` -- never a
/// best-effort pick, because every typed operator refuses `.unknown`.
fn unifyReturnTypes(return_types: []const RunarType) RunarType {
    if (return_types.len == 0) return .void;
    const first = return_types[0];
    var all_same = true;
    var all_bigint = true;
    var all_bytes = true;
    for (return_types) |t| {
        if (t != first) all_same = false;
        if (!isBigintFamily(t)) all_bigint = false;
        if (!isByteFamily(t)) all_bytes = false;
    }
    if (all_same) return first;
    if (all_bigint) return .bigint;
    if (all_bytes) return .byte_string;
    return .unknown;
}

/// Binary operators whose lowering depends on the operand family (FE-F1).
pub fn isTypedBinaryOp(op: BinOperator) bool {
    return switch (op) {
        .add, .eq, .neq, .bitand, .bitor, .bitxor => true,
        else => false,
    };
}

/// The lowering family of a resolved type: bytes, a script number, or none.
fn operandFamily(t: RunarType) ?types.OperandType {
    if (isByteFamily(t)) return .bytes;
    if (isBigintFamily(t) or t == .boolean) return .numeric;
    return null;
}

/// A type as the TS reference spells it in a diagnostic (`<unknown>` for an
/// unresolved one).
fn tsTypeName(t: RunarType) []const u8 {
    return if (t == .unknown) "<unknown>" else types.runarTypeToString(t);
}

/// D12 FE-F1: the one wording every tier emits.
pub const UNRESOLVED_OPERAND_TYPES_FMT = "Cannot resolve the operand types of '{s}' (got '{s}' and '{s}'): " ++
    "it must be known whether the operands are byte strings or numbers";

/// D12 FE-F4: the one wording every tier emits (types in first-seen order).
pub const INCOMPATIBLE_RETURN_TYPES_FMT = "Method '{s}' returns values of incompatible types ({s}); declare its return type";

/// D12 FE-F4: the one wording every tier emits.
/// N-511: the one wording every tier emits.
pub const MISSING_RETURN_FMT = "Method '{s}' declares return type '{s}' but does not return a value on every path";

/// N-511: the one wording every tier emits for a helper with no declared type.
pub const UNDECLARED_MISSING_RETURN_FMT = "Method '{s}' returns a value on some paths but not on every path";

/// F-0040: the one wording every tier emits.
pub const NON_TAIL_RETURN_FMT = "Method '{s}': this `return` is not the last statement executed on its path. R\u{00fa}nar has no early exit, so the statements after it would still run and a later `return` would replace its value. A `return` may only end the method, end an arm of a trailing if/else, or end the then-arm of a guard `if (c) {{ ... return x; }}` with no else that is itself in such a position. It may not appear in a loop body. Restructure the helper as an if/else.";

/// F-0040: the location of every `return` in `stmts` that is not the last
/// statement executed on its path.
///
/// The ANF lowerer gives a helper the value of its LAST lowered binding. It
/// rewrites exactly one early-exit shape: an `if` with no else whose then-arm
/// ends in a `return`, followed by more statements (the rest becomes the
/// else-arm). Any other `return` that is not last on its path is not an exit:
/// the statements after it still run and a later `return` replaces its value,
/// so a guard helper with `return false` nested two ifs deep and a trailing
/// `return true` compiled to always-true.
///
/// This walk mirrors the lowerer's statement loop and reports every `return`
/// the rewrite does not cover. It lives beside N-511 (not in the validator) so
/// that it is reported together with the other per-method type errors.
fn collectNonTailReturns(
    allocator: std.mem.Allocator,
    stmts: []const types.Statement,
    out: *std.ArrayListUnmanaged(?types.SourceLocation),
) void {
    for (stmts, 0..) |st, i| {
        const last = i + 1 == stmts.len;
        if (st == .if_stmt) {
            const f = st.if_stmt;
            const no_else = if (f.else_body) |eb| eb.len == 0 else true;
            // The one early-exit shape the lowerer rewrites: the rest of the
            // list becomes the else-arm, so both are in tail position.
            if (no_else and !last and endsWithReturn(f.then_body)) {
                collectNonTailReturns(allocator, f.then_body, out);
                collectNonTailReturns(allocator, stmts[i + 1 ..], out);
                return;
            }
        }
        if (!last) {
            collectAllReturns(allocator, stmts[i .. i + 1], out);
            continue;
        }
        switch (st) {
            .if_stmt => |f| {
                collectNonTailReturns(allocator, f.then_body, out);
                if (f.else_body) |eb| collectNonTailReturns(allocator, eb, out);
            },
            .for_stmt => |f| collectAllReturns(allocator, f.body, out),
            else => {},
        }
    }
}

/// F-0040: every `return` in `stmts`, at any nesting depth.
fn collectAllReturns(
    allocator: std.mem.Allocator,
    stmts: []const types.Statement,
    out: *std.ArrayListUnmanaged(?types.SourceLocation),
) void {
    for (stmts) |st| {
        switch (st) {
            .return_stmt => |r| out.append(allocator, r.source_loc) catch {},
            .if_stmt => |f| {
                collectAllReturns(allocator, f.then_body, out);
                if (f.else_body) |eb| collectAllReturns(allocator, eb, out);
            },
            .for_stmt => |f| collectAllReturns(allocator, f.body, out),
            else => {},
        }
    }
}

/// F-0040: the lowerer's `branchEndsWithReturn`: the list ends in a `return`,
/// or in an if/else whose arms both do.
fn endsWithReturn(stmts: []const types.Statement) bool {
    if (stmts.len == 0) return false;
    switch (stmts[stmts.len - 1]) {
        .return_stmt => return true,
        .if_stmt => |f| {
            if (f.else_body) |eb| return endsWithReturn(f.then_body) and endsWithReturn(eb);
            return false;
        },
        else => return false,
    }
}

/// N-511: whether a statement list returns a value on every path. A list
/// returns when one of its statements does; `return <value>` returns; an `if`
/// returns only when it has an else and both arms return; a loop or an
/// expression statement never counts. (Surfaces whose trailing expression is
/// the value, .runar.rs / .runar.move / .runar.rb, turn it into a return in
/// the parser.)
fn returnsOnEveryPath(stmts: []const types.Statement) bool {
    for (stmts) |st| {
        switch (st) {
            .return_stmt => |r| if (r.value != null) return true,
            .if_stmt => |f| if (f.else_body) |else_body| {
                if (returnsOnEveryPath(f.then_body) and returnsOnEveryPath(else_body)) return true;
            },
            else => {},
        }
    }
    return false;
}

/// N-511: whether a value-less `return` appears anywhere in the list.
fn hasBareReturn(stmts: []const types.Statement) bool {
    for (stmts) |st| {
        switch (st) {
            .return_stmt => |r| if (r.value == null) return true,
            .if_stmt => |f| {
                if (hasBareReturn(f.then_body)) return true;
                if (f.else_body) |else_body| if (hasBareReturn(else_body)) return true;
            },
            .for_stmt => |f| if (hasBareReturn(f.body)) return true,
            else => {},
        }
    }
    return false;
}

pub const DECLARED_RETURN_MISMATCH_FMT = "Method '{s}' returns '{s}', which is not assignable to its declared return type '{s}'";

/// Lightweight expression type inference without a type environment.
/// Used for property initializers (`checkPropertyInitializers`).
fn inferExprTypeStatic(expr: Expression) RunarType {
    return switch (expr) {
        .literal_int => .bigint,
        .literal_bigint => .bigint,
        .literal_bool => .boolean,
        .literal_bytes => .byte_string,
        .identifier => .unknown,
        .binary_op => |bin| {
            return switch (bin.op) {
                .add, .sub, .mul, .div, .mod, .bitand, .bitor, .bitxor, .lshift, .rshift => .bigint,
                .eq, .neq, .lt, .lte, .gt, .gte, .and_op, .or_op => .boolean,
            };
        },
        .unary_op => |un| {
            return switch (un.op) {
                .not => .boolean,
                .negate, .bitnot => .bigint,
            };
        },
        .call => |call| {
            // Expression-form asm<T>({...}) statically yields type T.
            if (std.mem.eql(u8, call.callee, "asm") and call.asm_return_type.len > 0) {
                if (std.mem.eql(u8, call.asm_return_type, "bigint")) return .bigint;
                if (std.mem.eql(u8, call.asm_return_type, "boolean")) return .boolean;
                if (std.mem.eql(u8, call.asm_return_type, "ByteString")) return .byte_string;
            }
            if (builtin_functions.get(call.callee)) |func_sig| return func_sig.return_type;
            return .unknown;
        },
        .method_call => |mc| {
            if (builtin_functions.get(mc.method)) |func_sig| return func_sig.return_type;
            return .unknown;
        },
        .ternary => |tern| {
            const cons_type = inferExprTypeStatic(tern.then_expr);
            if (cons_type != .unknown) return cons_type;
            return inferExprTypeStatic(tern.else_expr);
        },
        .increment, .decrement => .bigint,
        .property_access => .unknown,
        .index_access => .unknown,
        .array_literal => .unknown,
    };
}

// ============================================================================
// Tests
// ============================================================================

test "isSubtype: same type" {
    try std.testing.expect(isSubtype(.bigint, .bigint));
    try std.testing.expect(isSubtype(.boolean, .boolean));
    try std.testing.expect(isSubtype(.byte_string, .byte_string));
}

test "isSubtype: unknown is compatible with anything" {
    try std.testing.expect(isSubtype(.unknown, .bigint));
    try std.testing.expect(isSubtype(.bigint, .unknown));
    try std.testing.expect(isSubtype(.unknown, .unknown));
}

test "isSubtype: ByteString family" {
    try std.testing.expect(isSubtype(.pub_key, .byte_string));
    try std.testing.expect(isSubtype(.sig, .byte_string));
    try std.testing.expect(isSubtype(.sha256, .byte_string));
    try std.testing.expect(isSubtype(.ripemd160, .byte_string));
    try std.testing.expect(isSubtype(.addr, .byte_string));
    try std.testing.expect(isSubtype(.sig_hash_preimage, .byte_string));
    try std.testing.expect(isSubtype(.point, .byte_string));
    try std.testing.expect(!isSubtype(.bigint, .byte_string));
    try std.testing.expect(!isSubtype(.boolean, .byte_string));
}

test "isSubtype: bigint family" {
    try std.testing.expect(isSubtype(.rabin_sig, .bigint));
    try std.testing.expect(isSubtype(.rabin_pub_key, .bigint));
    try std.testing.expect(!isSubtype(.byte_string, .bigint));
    try std.testing.expect(!isSubtype(.boolean, .bigint));
}

test "isSubtype: not assignable across families" {
    try std.testing.expect(!isSubtype(.bigint, .boolean));
    try std.testing.expect(!isSubtype(.boolean, .bigint));
    try std.testing.expect(!isSubtype(.byte_string, .boolean));
    try std.testing.expect(!isSubtype(.pub_key, .bigint));
}

test "TypeEnv: define and lookup" {
    const allocator = std.testing.allocator;
    var env = try TypeEnv.init(allocator);
    defer env.deinit();

    env.define("x", .bigint);
    env.define("y", .boolean);
    try std.testing.expectEqual(.bigint, env.lookup("x").?);
    try std.testing.expectEqual(.boolean, env.lookup("y").?);
    try std.testing.expectEqual(null, env.lookup("z"));
}

test "TypeEnv: scoped shadowing" {
    const allocator = std.testing.allocator;
    var env = try TypeEnv.init(allocator);
    defer env.deinit();

    env.define("x", .bigint);
    try env.pushScope();
    env.define("x", .boolean);
    try std.testing.expectEqual(.boolean, env.lookup("x").?);
    env.popScope();
    try std.testing.expectEqual(.bigint, env.lookup("x").?);
}

test "builtin_functions: sha256 signature" {
    const func_sig = builtin_functions.get("sha256").?;
    try std.testing.expectEqual(1, func_sig.params.len);
    try std.testing.expectEqual(.byte_string, func_sig.params[0]);
    try std.testing.expectEqual(.sha256, func_sig.return_type);
}

test "builtin_functions: checkSig signature" {
    const func_sig = builtin_functions.get("checkSig").?;
    try std.testing.expectEqual(2, func_sig.params.len);
    try std.testing.expectEqual(.sig, func_sig.params[0]);
    try std.testing.expectEqual(.pub_key, func_sig.params[1]);
    try std.testing.expectEqual(.boolean, func_sig.return_type);
}

test "builtin_functions: all 60+ entries present" {
    const expected = [_][]const u8{
        "sha256",          "ripemd160",         "hash160",
        "hash256",         "checkSig",          "checkMultiSig",
        "checkPreimage",   "assert",            "len",
        "cat",             "substr",            "num2bin",
        "bin2num",         "reverseBytes",      "left",
        "right",           "split",             "int2str",
        "toByteString",
        "verifyRabinSig",  "verifyWOTS",        "verifySLHDSA_SHA2_128s",
        "verifySLHDSA_SHA2_128f",               "verifySLHDSA_SHA2_192s",
        "verifySLHDSA_SHA2_192f",               "verifySLHDSA_SHA2_256s",
        "verifySLHDSA_SHA2_256f",               "ecAdd",
        "ecMul",           "ecMulGen",          "ecNegate",
        "ecOnCurve",       "ecModReduce",       "ecEncodeCompressed",
        "ecMakePoint",     "ecPointX",          "ecPointY",
        "p256Add",         "p256Mul",           "p256MulGen",
        "p256Negate",      "p256OnCurve",       "p256EncodeCompressed",
        "verifyECDSA_P256",
        "p384Add",         "p384Mul",           "p384MulGen",
        "p384Negate",      "p384OnCurve",       "p384EncodeCompressed",
        "verifyECDSA_P384",
        "sha256Compress",  "sha256Finalize",    "blake3Compress",
        "blake3Hash",
        "bbFieldAdd",      "bbFieldSub",        "bbFieldMul",
        "bbFieldInv",
        "bbExt4Mul0",      "bbExt4Mul1",        "bbExt4Mul2",
        "bbExt4Mul3",      "bbExt4Inv0",        "bbExt4Inv1",
        "bbExt4Inv2",      "bbExt4Inv3",
        "kbFieldAdd",      "kbFieldSub",        "kbFieldMul",
        "kbFieldInv",
        "kbExt4Mul0",      "kbExt4Mul1",        "kbExt4Mul2",
        "kbExt4Mul3",      "kbExt4Inv0",        "kbExt4Inv1",
        "kbExt4Inv2",      "kbExt4Inv3",
        "bn254FieldAdd",   "bn254FieldSub",     "bn254FieldMul",
        "bn254FieldInv",   "bn254FieldNeg",
        "bn254G1Add",      "bn254G1ScalarMul",  "bn254G1Negate",
        "bn254G1OnCurve",
        "merkleRootSha256",  "merkleRootHash256",
        "abs",               "min",
        "max",             "within",            "safediv",
        "safemod",         "clamp",             "sign",
        "pow",             "mulDiv",            "percentOf",
        "sqrt",            "gcd",               "divmod",
        "log2",            "bool",              "exit",
        "pack",            "unpack",            "extractVersion",
        "extractHashPrevouts",                  "extractHashSequence",
        "extractOutpoint", "extractInputIndex", "extractScriptCode",
        "extractAmount",   "extractSequence",   "extractOutputHash",
        "extractOutputs",  "extractLocktime",   "extractSigHashType",
        // Intent sub-covenant intrinsics (BSVM Phase 13)
        "extractPrevOutputScript", "requireOutputP2PKH", "currentBlockHeight",
        "continuationAmount",
    };
    for (expected) |name| {
        try std.testing.expect(builtin_functions.get(name) != null);
    }
}

test "typeCheck: empty contract passes" {
    const allocator = std.testing.allocator;
    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: valid bigint arithmetic" {
    const allocator = std.testing.allocator;

    // Build: const x: bigint = 1 + 2;
    const bin = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bin);
    bin.* = .{ .op = .add, .left = .{ .literal_int = 1 }, .right = .{ .literal_int = 2 } };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "x", .type_info = .bigint, .value = .{ .binary_op = bin } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: type mismatch in variable declaration" {
    const allocator = std.testing.allocator;

    // Build: const x: boolean = 42;  (bigint assigned to boolean)
    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "x", .type_info = .boolean, .value = .{ .literal_int = 42 } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "not assignable") != null);
}

// N-323: a local annotated with an unrecognised type name (every parser lowers
// it to `.unknown`, which `isSubtype` accepts against anything) compiled.
// Proves the checker refuses an annotated `const`/`let` whose annotation is
// `.unknown`, quoting the spelled name, and that an UNANNOTATED local (also
// `.unknown` until inferred) is still accepted. Does not prove any parser
// records the spelled name; conformance/negatives/n323-* covers the source path.
test "typeCheck: N-323 local with unknown type annotation is refused" {
    const allocator = std.testing.allocator;

    const stmts = try allocator.alloc(Statement, 2);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "x", .type_info = .unknown, .type_name = "TTT", .value = .{ .literal_int = 42 } } };
    stmts[1] = .{ .let_decl = .{ .name = "y", .type_info = .unknown, .type_name = "UUU", .value = .{ .literal_int = 1 } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(2, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "type 'bigint' is not assignable to type 'TTT'") != null);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[1], "type 'bigint' is not assignable to type 'UUU'") != null);
}

test "typeCheck: N-323 unannotated local is still accepted" {
    const allocator = std.testing.allocator;

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "x", .value = .{ .literal_int = 42 } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

// N-234: a property initializer of the wrong literal family compiled
// without complaint. Proves only the Zig tier's checkPropertyInitializers;
// the 7-tier cross-compiler shape is conformance/negatives/N233-*.

test "typeCheck: N-234 rejects a ByteString literal initializing a bigint property" {
    const allocator = std.testing.allocator;

    // readonly x: bigint = 'ab';
    const properties = try allocator.alloc(types.PropertyNode, 1);
    defer allocator.free(properties);
    properties[0] = .{
        .name = "x",
        .type_info = .bigint,
        .readonly = true,
        .initializer = .{ .literal_bytes = .{ .value = "ab" } },
    };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = properties,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "type 'ByteString' is not assignable to type 'bigint'") != null);
}

test "typeCheck: N-234 rejects a toByteString(...) literal initializing a bigint property" {
    const allocator = std.testing.allocator;

    // readonly x: bigint = toByteString('ab');
    var args = [_]Expression{.{ .literal_bytes = .{ .value = "ab" } }};
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    call.* = .{ .callee = "toByteString", .args = args[0..] };

    const properties = try allocator.alloc(types.PropertyNode, 1);
    defer allocator.free(properties);
    properties[0] = .{
        .name = "x",
        .type_info = .bigint,
        .readonly = true,
        .initializer = .{ .call = call },
    };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = properties,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "type 'ByteString' is not assignable to type 'bigint'") != null);
}

test "typeCheck: N-234 still accepts a well-typed scalar initializer" {
    const allocator = std.testing.allocator;

    // readonly x: bigint = 1;
    const properties = try allocator.alloc(types.PropertyNode, 1);
    defer allocator.free(properties);
    properties[0] = .{
        .name = "x",
        .type_info = .bigint,
        .readonly = true,
        .initializer = .{ .literal_int = 1 },
    };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = properties,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: if condition must be boolean" {
    const allocator = std.testing.allocator;

    // Build: if (42) { }
    const then_body = try allocator.alloc(Statement, 0);
    defer allocator.free(then_body);

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .if_stmt = .{ .condition = .{ .literal_int = 42 }, .then_body = then_body } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "if condition must be boolean") != null);
}

test "typeCheck: unknown function error" {
    const allocator = std.testing.allocator;

    // Build: Math.floor(x)  -> as a direct call to "Math.floor"
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    const args = try allocator.alloc(Expression, 1);
    defer allocator.free(args);
    args[0] = .{ .literal_int = 1 };
    call.* = .{ .callee = "floor", .args = args };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .call = call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "unknown function") != null);
}

// F-208: Rúnar has no first-class functions. A bound local variable used as
// a callee used to fall into the "local variable" branch and return
// `.unknown` with NO diagnostic, silently accepting the call:
//   const f: bigint = a; const r = f(a, a, a);
test "typeCheck: local variable called as function is rejected" {
    const allocator = std.testing.allocator;

    const args = try allocator.alloc(Expression, 3);
    defer allocator.free(args);
    args[0] = .{ .identifier = "a" };
    args[1] = .{ .identifier = "a" };
    args[2] = .{ .identifier = "a" };
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    call.* = .{ .callee = "f", .args = args };

    const stmts = try allocator.alloc(Statement, 2);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "f", .value = .{ .identifier = "a" } } };
    stmts[1] = .{ .const_decl = .{ .name = "r", .value = .{ .call = call } } };

    const params = try allocator.alloc(types.ParamNode, 1);
    defer allocator.free(params);
    params[0] = .{ .name = "a", .type_info = .bigint };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "check", .is_public = true, .params = params, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    var found = false;
    for (result.errors) |e| {
        if (std.mem.indexOf(u8, e, "not callable") != null) found = true;
    }
    try std.testing.expect(found);
}

test "typeCheck: valid builtin call sha256" {
    const allocator = std.testing.allocator;

    // Build: const h = sha256(b"cafe");
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    const args = try allocator.alloc(Expression, 1);
    defer allocator.free(args);
    args[0] = .{ .literal_bytes = .{ .value = "cafe" } };
    call.* = .{ .callee = "sha256", .args = args };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "h", .type_info = .sha256, .value = .{ .call = call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: wrong arg type for builtin" {
    const allocator = std.testing.allocator;

    // Build: sha256(42) — int instead of ByteString
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    const args = try allocator.alloc(Expression, 1);
    defer allocator.free(args);
    args[0] = .{ .literal_int = 42 };
    call.* = .{ .callee = "sha256", .args = args };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .call = call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "expected 'ByteString'") != null);
}

test "typeCheck: wrong arity for builtin" {
    const allocator = std.testing.allocator;

    // Build: sha256(b"a", b"b") — 2 args instead of 1
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    const args = try allocator.alloc(Expression, 2);
    defer allocator.free(args);
    args[0] = .{ .literal_bytes = .{ .value = "a" } };
    args[1] = .{ .literal_bytes = .{ .value = "b" } };
    call.* = .{ .callee = "sha256", .args = args };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .call = call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "expects 1 argument") != null);
}

test "typeCheck: affine value consumed twice" {
    const allocator = std.testing.allocator;

    // Build a method that calls checkSig(mySig, pk) twice with the same Sig
    const params = try allocator.alloc(types.ParamNode, 2);
    defer allocator.free(params);
    params[0] = .{ .name = "mySig", .type_info = .sig, .type_name = "Sig" };
    params[1] = .{ .name = "pk", .type_info = .pub_key, .type_name = "PubKey" };

    const call1 = try allocator.create(types.CallExpr);
    defer allocator.destroy(call1);
    const args1 = try allocator.alloc(Expression, 2);
    defer allocator.free(args1);
    args1[0] = .{ .identifier = "mySig" };
    args1[1] = .{ .identifier = "pk" };
    call1.* = .{ .callee = "checkSig", .args = args1 };

    const call2 = try allocator.create(types.CallExpr);
    defer allocator.destroy(call2);
    const args2 = try allocator.alloc(Expression, 2);
    defer allocator.free(args2);
    args2[0] = .{ .identifier = "mySig" };
    args2[1] = .{ .identifier = "pk" };
    call2.* = .{ .callee = "checkSig", .args = args2 };

    const stmts = try allocator.alloc(Statement, 2);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .call = call1 } } };
    stmts[1] = .{ .expr_stmt = .{ .expr = .{ .call = call2 } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = params, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "affine value 'mySig' has already been consumed") != null);
}

test "typeCheck: affine value single use is fine" {
    const allocator = std.testing.allocator;

    const params = try allocator.alloc(types.ParamNode, 2);
    defer allocator.free(params);
    params[0] = .{ .name = "mySig", .type_info = .sig, .type_name = "Sig" };
    params[1] = .{ .name = "pk", .type_info = .pub_key, .type_name = "PubKey" };

    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    const args = try allocator.alloc(Expression, 2);
    defer allocator.free(args);
    args[0] = .{ .identifier = "mySig" };
    args[1] = .{ .identifier = "pk" };
    call.* = .{ .callee = "checkSig", .args = args };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .call = call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = params, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: logical operator requires boolean" {
    const allocator = std.testing.allocator;

    // Build: 1 && true  — left is bigint, should error
    const bin = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bin);
    bin.* = .{ .op = .and_op, .left = .{ .literal_int = 1 }, .right = .{ .literal_bool = true } };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .binary_op = bin } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "must be boolean") != null);
}

test "typeCheck: unary not requires boolean" {
    const allocator = std.testing.allocator;

    // Build: !42 — operand is bigint
    const un = try allocator.create(types.UnaryOp);
    defer allocator.destroy(un);
    un.* = .{ .op = .not, .operand = .{ .literal_int = 42 } };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .unary_op = un } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "operand of '!' must be boolean") != null);
}

test "typeCheck: property access from this" {
    const allocator = std.testing.allocator;

    // Build a contract with a property and a method accessing this.counter
    const props = try allocator.alloc(types.PropertyNode, 1);
    defer allocator.free(props);
    props[0] = .{ .name = "counter", .type_info = .bigint, .readonly = false };

    // Build: const x: bigint = this.counter;
    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{
        .name = "x",
        .type_info = .bigint,
        .value = .{ .property_access = .{ .object = "this", .property = "counter" } },
    } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "increment", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .smart_contract,
        .properties = props,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: stateful contract has txPreimage" {
    const allocator = std.testing.allocator;

    // Build: const pre: SigHashPreimage = this.txPreimage;
    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{
        .name = "pre",
        .type_info = .sig_hash_preimage,
        .value = .{ .property_access = .{ .object = "this", .property = "txPreimage" } },
    } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "Stateful",
        .parent_class = .stateful_smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: comparison operator types" {
    const allocator = std.testing.allocator;

    // Build: true < 1 — left is boolean, should error
    const bin = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bin);
    bin.* = .{ .op = .lt, .left = .{ .literal_bool = true }, .right = .{ .literal_int = 1 } };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .binary_op = bin } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "must be bigint") != null);
}

test "typeCheck: method call this.getStateScript" {
    const allocator = std.testing.allocator;

    const mc = try allocator.create(types.MethodCall);
    defer allocator.destroy(mc);
    mc.* = .{ .object = "this", .method = "getStateScript", .args = &.{} };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{
        .name = "script",
        .type_info = .byte_string,
        .value = .{ .method_call = mc },
    } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .stateful_smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: assert special case with 2 args" {
    const allocator = std.testing.allocator;

    // Build: assert(true, "msg")
    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    const args = try allocator.alloc(Expression, 2);
    defer allocator.free(args);
    args[0] = .{ .literal_bool = true };
    args[1] = .{ .literal_bytes = .{ .value = "error message" } };
    call.* = .{ .callee = "assert", .args = args };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .call = call } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: equality across ByteString subtypes is fine" {
    const allocator = std.testing.allocator;

    // Build: sha256Result === ripemd160Result (both ByteString family)
    const params = try allocator.alloc(types.ParamNode, 2);
    defer allocator.free(params);
    params[0] = .{ .name = "a", .type_info = .sha256, .type_name = "Sha256" };
    params[1] = .{ .name = "b", .type_info = .ripemd160, .type_name = "Ripemd160" };

    const bin = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bin);
    bin.* = .{ .op = .eq, .left = .{ .identifier = "a" }, .right = .{ .identifier = "b" } };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .binary_op = bin } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = params, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(0, result.errors.len);
}

test "typeCheck: incompatible equality comparison" {
    const allocator = std.testing.allocator;

    // Build: 42 === true  (bigint vs boolean — not compatible)
    const bin = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bin);
    bin.* = .{ .op = .eq, .left = .{ .literal_int = 42 }, .right = .{ .literal_bool = true } };

    const stmts = try allocator.alloc(Statement, 1);
    defer allocator.free(stmts);
    stmts[0] = .{ .expr_stmt = .{ .expr = .{ .binary_op = bin } } };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = &.{}, .body = stmts };

    const contract = ContractNode{
        .name = "TestContract",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);
    try std.testing.expectEqual(1, result.errors.len);
    try std.testing.expect(std.mem.indexOf(u8, result.errors[0], "cannot compare") != null);
}

test "inferExprTypeStatic: literal types" {
    try std.testing.expectEqual(.bigint, inferExprTypeStatic(.{ .literal_int = 42 }));
    try std.testing.expectEqual(.boolean, inferExprTypeStatic(.{ .literal_bool = true }));
    try std.testing.expectEqual(.byte_string, inferExprTypeStatic(.{ .literal_bytes = .{ .value = "ff" } }));
}

test "inferExprTypeStatic: binary ops" {
    const allocator = std.testing.allocator;
    const bin = try allocator.create(types.BinaryOp);
    defer allocator.destroy(bin);

    bin.* = .{ .op = .add, .left = .{ .literal_int = 1 }, .right = .{ .literal_int = 2 } };
    try std.testing.expectEqual(.bigint, inferExprTypeStatic(.{ .binary_op = bin }));

    bin.* = .{ .op = .eq, .left = .{ .literal_int = 1 }, .right = .{ .literal_int = 2 } };
    try std.testing.expectEqual(.boolean, inferExprTypeStatic(.{ .binary_op = bin }));
}

test "isAffineType: Sig and SigHashPreimage" {
    try std.testing.expect(isAffineType(.sig));
    try std.testing.expect(isAffineType(.sig_hash_preimage));
    try std.testing.expect(!isAffineType(.bigint));
    try std.testing.expect(!isAffineType(.pub_key));
    try std.testing.expect(!isAffineType(.boolean));
}

test "isByteFamily: comprehensive" {
    try std.testing.expect(isByteFamily(.byte_string));
    try std.testing.expect(isByteFamily(.pub_key));
    try std.testing.expect(isByteFamily(.sig));
    try std.testing.expect(isByteFamily(.sha256));
    try std.testing.expect(isByteFamily(.ripemd160));
    try std.testing.expect(isByteFamily(.addr));
    try std.testing.expect(isByteFamily(.sig_hash_preimage));
    try std.testing.expect(isByteFamily(.point));
    try std.testing.expect(!isByteFamily(.bigint));
    try std.testing.expect(!isByteFamily(.boolean));
}

test "isBigintFamily: comprehensive" {
    try std.testing.expect(isBigintFamily(.bigint));
    try std.testing.expect(isBigintFamily(.rabin_sig));
    try std.testing.expect(isBigintFamily(.rabin_pub_key));
    try std.testing.expect(!isBigintFamily(.byte_string));
    try std.testing.expect(!isBigintFamily(.boolean));
    try std.testing.expect(!isBigintFamily(.pub_key));
}

// ---------------------------------------------------------------------------
// N-019: FixedArray element increments, and where they are made safe.
// ---------------------------------------------------------------------------

// `inferExprType`'s `.index_access` arm returns `.unknown` unconditionally — it
// never resolves a FixedArray property base to its element type. Element types
// are resolved at the sites that can act on them, off the DECLARED property:
// `inferOperandType` (the R-073 shape).
//
// N-097 added the first two of those sites: `checkBinaryExpr`'s two operands,
// so `assert(this.xs[0] >= 0n)` and `arr[i] = arr[i] + 1` compile here and are
// byte-identical to the other six tiers. Runtime-index WRITES
// (`this.board[i] = v`) were always unaffected.
//
// N-019's history is why the `.increment` / `.decrement` arms came last. In six
// tiers `this.board[i]++` emitted NO state continuation at all — pass 3b
// rewrote the increment's operand into a read ternary and the write was
// dropped, leaving the spending path unconstrained (the fund-loss bug, fixed by
// `4c062371`). This tier refused the construct instead, which was safe and was
// also the reason the pass-3b desugar could not be ported: it would have been
// dead code behind a type error.
//
// N-124 UPDATE: the prerequisite was met, and the refusal is gone.
// `expand_fixed_arrays.zig` now desugars a statement-position
// `this.board[i]++` into `this.board[idx] = this.board[idx] + 1` through the
// existing `rewriteIndexAssign` path — the same rewrite the other six tiers
// carry since `4c062371` — and REFUSES the expression form, which cannot be
// desugared. With the write-back guaranteed, the `.increment` / `.decrement`
// arms route through `inferOperandType` like every other operand.
//
// The invariant that replaced the refusal, and the thing to protect: an
// increment that TYPES here must also WRITE BACK. `src/tests/n124_fixed_array_increment.zig`
// pins it three ways — both index forms byte-identical to the Go tier,
// `arr[i]++` byte-identical to `arr[i] = arr[i] + 1n`, and a no-mutation
// control whose script is strictly shorter (that difference is the state
// continuation whose absence WAS the N-019 fund loss).
// See also `src/tests/n097_fixed_array_element_read.zig`.
fn n019ArrayElementIncrementContract(alloc: Allocator) !ContractNode {
    const board_read = try alloc.create(types.IndexAccess);
    board_read.* = .{
        .object = .{ .property_access = .{ .object = "this", .property = "board" } },
        .index = .{ .identifier = "i" },
    };
    const inc = try alloc.create(types.IncrementExpr);
    inc.* = .{ .operand = .{ .index_access = board_read }, .prefix = false };

    const body = try alloc.alloc(Statement, 1);
    body[0] = .{ .expr_stmt = .{ .expr = .{ .increment = inc } } };

    const params = try alloc.alloc(types.ParamNode, 1);
    params[0] = .{ .name = "i", .type_info = .bigint };

    const methods = try alloc.alloc(MethodNode, 1);
    methods[0] = .{ .name = "bump", .is_public = true, .params = params, .body = body };

    const props = try alloc.alloc(types.PropertyNode, 1);
    props[0] = .{
        .name = "board",
        .type_info = .fixed_array,
        .readonly = false,
        .fixed_array_length = 3,
        .fixed_array_element = .bigint,
        .fixed_array_depth = 1,
    };

    return .{
        .name = "BumpIncr",
        .parent_class = .stateful_smart_contract,
        .properties = props,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
}

test "N-019: `this.board[i]++` types, because pass 3b now writes it back" {
    // WAS: "is rejected, not silently miscompiled". The refusal was never the
    // goal — it was the safe answer available while the pass-3b increment
    // desugar was unported, and the tripwire above said so in as many words:
    // "Port the pass-3b desugar BEFORE relaxing this."
    //
    // N-124 ported it. `expand_fixed_arrays.zig` turns a statement-position
    // `this.board[i]++` into `this.board[idx] = this.board[idx] + 1` through
    // the existing `rewriteIndexAssign` path, so the increment that types here
    // also writes back and also carries a state continuation — byte-identical
    // to the Go tier. Expression position stays refused, in that pass rather
    // than in this one.
    //
    // What still must not happen is this arm typing an element read it cannot
    // write back. That is covered where it belongs now:
    // `src/tests/n124_fixed_array_increment.zig` pins both forms against the
    // Go tier's bytes, pins `arr[i]++` equal to `arr[i] = arr[i] + 1n`, and
    // pins the expression form as an error.
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const contract = try n019ArrayElementIncrementContract(alloc);
    const result = try typeCheck(alloc, contract);

    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
}

// -----------------------------------------------------------------------
// F-216: a heterogeneous array literal bound to a local const before
// reaching checkMultiSig() must still be rejected.
//
// checkMultiSig's special case (above) validates a Sig[]/PubKey[] argument
// element-by-element ONLY when the argument is a literal `.array_literal`
// AT THE CALL SITE. The generic `.array_literal` arm of `inferExprType`
// — reached for any OTHER expression position, including a `const`
// initializer — used to just walk elements for side effects (so a call
// nested in one still reached the unknown-function rule) and return
// `.unknown` unconditionally, with no comparison between elements. Binding
// `[s, 1n]` to `const sigs = ...` and passing the identifier `sigs` to
// checkMultiSig therefore hit the special case's `else` branch (identifier,
// not a literal), which only infers for side effects and validates nothing,
// so the heterogeneous array sailed through untyped and compiled.
//
// Six peer tiers (TS, Go, Rust, Python, Ruby, Java) do not have this gap:
// their generic array-literal arm already compares every element against
// the first element's type (F-063), so the SAME local-binding shape is
// caught at the `const sigs = [s, 1n]` statement itself, before
// checkMultiSig is ever reached. This test ports that behaviour to Zig's
// generic arm with the same diagnostic wording.
//
// Proves: a `const` bound to a heterogeneous array literal is rejected by
// the typechecker with an "Array element type mismatch" diagnostic, closing
// the one shape that bypassed checkMultiSig's own per-argument check.
// Does not prove: cross-tier hex/byte parity, or that every OTHER consumer
// of a local array-typed identifier (there are none yet — arrays are not
// first-class values in this language) is covered.
test "F-216: a heterogeneous array literal bound to a local const is rejected" {
    const allocator = std.testing.allocator;

    var sig_elems = [_]Expression{ .{ .identifier = "s" }, .{ .literal_int = 1 } };

    const pk_elems = try allocator.alloc(Expression, 2);
    defer allocator.free(pk_elems);
    pk_elems[0] = .{ .identifier = "pk" };
    pk_elems[1] = .{ .identifier = "pk2" };

    const call_args = try allocator.alloc(Expression, 2);
    defer allocator.free(call_args);
    call_args[0] = .{ .identifier = "sigs" };
    call_args[1] = .{ .array_literal = pk_elems };

    const call = try allocator.create(types.CallExpr);
    defer allocator.destroy(call);
    call.* = .{ .callee = "checkMultiSig", .args = call_args };

    const stmts = try allocator.alloc(Statement, 2);
    defer allocator.free(stmts);
    stmts[0] = .{ .const_decl = .{ .name = "sigs", .value = .{ .array_literal = &sig_elems } } };
    stmts[1] = .{ .assert_stmt = .{ .condition = .{ .call = call } } };

    const params = try allocator.alloc(types.ParamNode, 1);
    defer allocator.free(params);
    params[0] = .{ .name = "s", .type_info = .sig };

    const props = try allocator.alloc(types.PropertyNode, 2);
    defer allocator.free(props);
    props[0] = .{ .name = "pk", .type_info = .pub_key, .readonly = true };
    props[1] = .{ .name = "pk2", .type_info = .pub_key, .readonly = true };

    const methods = try allocator.alloc(MethodNode, 1);
    defer allocator.free(methods);
    methods[0] = .{ .name = "unlock", .is_public = true, .params = params, .body = stmts };

    const contract = ContractNode{
        .name = "ProbeSigArray",
        .parent_class = .smart_contract,
        .properties = props,
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = methods,
    };
    const result = try typeCheck(allocator, contract);
    defer result.deinit(allocator);

    var found = false;
    for (result.errors) |e| {
        if (std.mem.indexOf(u8, e, "Array element type mismatch") != null) found = true;
    }
    try std.testing.expect(found);
}
