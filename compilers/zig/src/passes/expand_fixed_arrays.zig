//! Pass 3b: Expand fixed-size array properties into scalar sibling fields.
//!
//! Zig port of `packages/runar-compiler/src/passes/03b-expand-fixed-arrays.ts`.
//! Runs after typecheck and before ANF lowering. Takes a ContractNode whose
//! properties may contain `FixedArray<T, N>` declarations (represented in the
//! Zig AST as `type_info == .fixed_array` with `fixed_array_length` and
//! `fixed_array_element` populated) and rewrites it so that every downstream
//! pass sees an equivalent contract with N scalar siblings `<name>__0 ..
//! <name>__{N-1}` and all `this.<name>[i]` reads/writes replaced by direct
//! member access (literal index) or if/else dispatch (runtime index).
//!
//! Matches the TypeScript reference pass semantically:
//!   - Literal index: rewrite to direct `<name>__K` property access
//!     (out-of-range literal is a compile error)
//!   - Runtime read in expression context: nested ternary chain, terminal is
//!     the last slot (no bounds check)
//!   - Runtime read in statement context (const x = this.arr[i] or target =
//!     this.arr[i]): statement-form fallback+if-chain
//!   - Runtime write: if/else chain with assert(false) final else
//!   - Nested literal chain: resolved via `tryResolveLiteralIndexChain`
//!   - Nested runtime: compile error
//!   - Nesting at any depth; a shape the parser did not fully record is refused
//!
//! Allocation rule: all synthetic AST nodes (statements, expressions,
//! synthetic_array_chain slices) are allocated from the pass's `allocator`,
//! which the caller provides. For the main compile pipeline this is the same
//! arena that owns the AST, so lifetimes are trivially correct.

const std = @import("std");
const types = @import("../ir/types.zig");
const typecheck = @import("typecheck.zig");
const validate = @import("validate.zig");

const Allocator = std.mem.Allocator;

const ContractNode = types.ContractNode;
const PropertyNode = types.PropertyNode;
const SyntheticArrayLevel = types.SyntheticArrayLevel;
const ConstructorNode = types.ConstructorNode;
const MethodNode = types.MethodNode;
const Statement = types.Statement;
const Expression = types.Expression;
const ConstDecl = types.ConstDecl;
const LetDecl = types.LetDecl;
const Assign = types.Assign;
const IfStmt = types.IfStmt;
const AssertStmt = types.AssertStmt;
const BinaryOp = types.BinaryOp;
const UnaryOp = types.UnaryOp;
const CallExpr = types.CallExpr;
const MethodCall = types.MethodCall;
const Ternary = types.Ternary;
const IndexAccess = types.IndexAccess;
const IncrementExpr = types.IncrementExpr;
const DecrementExpr = types.DecrementExpr;
const PropertyAccess = types.PropertyAccess;
const RunarType = types.RunarType;
const BinOperator = types.BinOperator;
const CompilerDiagnostic = types.CompilerDiagnostic;

pub const ExpandError = error{OutOfMemory};

pub const Result = struct {
    contract: ContractNode,
    errors: []CompilerDiagnostic,
};

/// Expand fixed-array properties in `contract` into scalar siblings, rewriting
/// every `this.<name>[i]` read/write into literal-index or runtime-dispatch
/// form. Pure AST→AST. All synthetic nodes are allocated with `allocator`.
pub fn expand(allocator: Allocator, contract: ContractNode) ExpandError!Result {
    // Early out: no fixed-array properties at all.
    var has_any = false;
    for (contract.properties) |p| {
        if (p.type_info == .fixed_array and p.fixed_array_length > 0) {
            has_any = true;
            break;
        }
    }
    if (!has_any) {
        return .{ .contract = contract, .errors = &.{} };
    }

    var ctx = Ctx{
        .allocator = allocator,
        .methods = contract.methods,
        .errors = .empty,
        .array_map = .empty,
        .synthetic_arrays = .empty,
        .temp_counter = 0,
        .order_effect = false,
        .order_read = false,
        .order_cond = 0,
    };
    defer ctx.array_map.deinit(allocator);
    defer ctx.synthetic_arrays.deinit(allocator);

    try ctx.collectArrays(contract);
    if (ctx.errors.items.len > 0) {
        return .{ .contract = contract, .errors = try ctx.errors.toOwnedSlice(allocator) };
    }

    const new_props = try ctx.rewriteProperties(contract);
    if (ctx.errors.items.len > 0) {
        return .{ .contract = contract, .errors = try ctx.errors.toOwnedSlice(allocator) };
    }

    const new_ctor = try ctx.rewriteConstructor(contract.constructor);
    const new_methods = try allocator.alloc(MethodNode, contract.methods.len);
    for (contract.methods, 0..) |m, i| {
        new_methods[i] = try ctx.rewriteMethod(m);
    }

    if (ctx.errors.items.len > 0) {
        return .{ .contract = contract, .errors = try ctx.errors.toOwnedSlice(allocator) };
    }

    var out = contract;
    out.properties = new_props;
    out.constructor = new_ctor;
    out.methods = new_methods;
    return .{ .contract = out, .errors = &.{} };
}

// ============================================================================
// Context & metadata
// ============================================================================

const ArrayMeta = struct {
    root_name: []const u8,
    length: u32,
    element: RunarType,
    slot_names: []const []const u8,
    slot_is_array: bool,
    /// Nested element length (non-zero only for FixedArray<FixedArray<T, M>, N>).
    nested_length: u32,
    /// For nested arrays, per-slot sub-meta keyed by slot name.
    nested: ?std.StringHashMapUnmanaged(*ArrayMeta) = null,
};

/// Which literal family a FixedArray element type demands, or null when the
/// type is not one this pass can judge (it then declines to complain). N-133.
///
/// The two predicates are typecheck.zig's, not copies -- a second list is how
/// the ByteString family drifted once already (see the N-076 note there).
fn familyOfElementType(t: RunarType) ?[]const u8 {
    if (t == .boolean) return "boolean";
    if (typecheck.isBigintFamily(t)) return "bigint";
    if (typecheck.isByteFamily(t)) return "ByteString";
    return null;
}

/// The literal family of an initializer element, or null. N-133.
///
/// N-234: `toByteString('<hex>')` IS the ByteStringLiteral production (see
/// validate.zig's `isToByteStringLiteral` and spec/grammar.md section 11).
/// Checking only the bare `literal_bytes` AST node let a call-wrapped
/// ByteString element (`FixedArray<bigint, 2> = [toByteString('ab'), 0n]`)
/// slip past this family check.
fn familyOfLiteral(expr: Expression) ?[]const u8 {
    if (validate.isToByteStringLiteral(expr)) return "ByteString";
    return switch (expr) {
        // F-0405: an integer past i64 parses as `.literal_bigint`, and
        // `-<integer literal>` is a literal initializer too (validate.zig's
        // `isLiteralExpression`); without these arms neither had a family and
        // such an element in a boolean or ByteString slot was never judged.
        .literal_int, .literal_bigint => "bigint",
        .unary_op => |u| if (u.op == .negate) switch (u.operand) {
            .literal_int, .literal_bigint => "bigint",
            else => null,
        } else null,
        .literal_bool => "boolean",
        .literal_bytes => "ByteString",
        else => null,
    };
}

/// The declared element type as it appears in a diagnostic. N-133.
fn typeDisplayName(t: RunarType) []const u8 {
    return switch (t) {
        .bigint => "bigint", .boolean => "boolean", .byte_string => "ByteString",
        .pub_key => "PubKey", .sig => "Sig", .sha256 => "Sha256",
        .ripemd160 => "Ripemd160", .addr => "Addr",
        .sig_hash_preimage => "SigHashPreimage", .rabin_sig => "RabinSig",
        .rabin_pub_key => "RabinPubKey", .point => "Point",
        .p256_point => "P256Point", .p384_point => "P384Point",
        .fixed_array => "FixedArray",
        else => "unknown",
    };
}

const Ctx = struct {
    allocator: Allocator,
    errors: std.ArrayListUnmanaged(CompilerDiagnostic),
    array_map: std.StringHashMapUnmanaged(*ArrayMeta),
    synthetic_arrays: std.StringHashMapUnmanaged(*ArrayMeta),
    temp_counter: u32,
    /// F-0412: the contract's methods. ANF lowering lowers a bare `name(...)`
    /// call to a `method_call` when `name` is one of them, so for the N-048
    /// order guard such a call may write state.
    methods: []const MethodNode,
    /// N-048: evaluation-order state for the statement being rewritten. A
    /// computed index is hoisted to a `const __idx_K` in front of its whole
    /// statement, which is only sound when nothing the statement evaluates
    /// earlier can observe or be observed by the move. `order_effect`: a side
    /// effect (`++`/`--`, a method call) was already evaluated; `order_read`:
    /// a non-literal value was already read; `order_cond`: inside an operand
    /// that is only conditionally evaluated (right of &&/||, a ternary arm).
    order_effect: bool,
    order_read: bool,
    order_cond: u32,

    fn resetOrder(self: *Ctx) void {
        self.order_effect = false;
        self.order_read = false;
        self.order_cond = 0;
    }

    fn pushError(self: *Ctx, msg: []const u8) !void {
        const dup = try self.allocator.dupe(u8, msg);
        try self.errors.append(self.allocator, .{ .message = dup });
    }

    fn pushErrorFmt(self: *Ctx, comptime fmt: []const u8, args: anytype) !void {
        const msg = try std.fmt.allocPrint(self.allocator, fmt, args);
        try self.errors.append(self.allocator, .{ .message = msg });
    }

    fn freshName(self: *Ctx, comptime tag: []const u8) ![]const u8 {
        const n = self.temp_counter;
        self.temp_counter += 1;
        return try std.fmt.allocPrint(self.allocator, "__{s}_{d}", .{ tag, n });
    }

    // ------------------------------------------------------------------
    // Collect phase
    // ------------------------------------------------------------------

    fn collectArrays(self: *Ctx, contract: ContractNode) !void {
        for (contract.properties) |prop| {
            if (prop.type_info != .fixed_array) continue;
            if (prop.fixed_array_length == 0) continue;
            const meta = try self.buildMetaFromProp(prop);
            if (meta) |m| {
                try self.array_map.put(self.allocator, prop.name, m);
            }
        }
    }

    fn buildMetaFromProp(self: *Ctx, prop: PropertyNode) !?*ArrayMeta {
        if (prop.fixed_array_element == .void) {
            try self.pushErrorFmt(
                "FixedArray element type cannot be 'void' (property '{s}')",
                .{prop.name},
            );
            return null;
        }
        if (prop.fixed_array_length == 0) {
            try self.pushErrorFmt(
                "FixedArray length must be a positive integer (property '{s}')",
                .{prop.name},
            );
            return null;
        }
        // F-0210: a nested array is expanded only when the parser recorded its
        // whole shape. Fewer recorded levels than declared used to expand into
        // too few slots, whose element writes were then dropped.
        if (prop.fixed_array_element == .fixed_array and
            (prop.fixed_array_nested_length == 0 or
                prop.fixed_array_leaf == .unknown or prop.fixed_array_leaf == .fixed_array or
                prop.fixed_array_depth > 2 + prop.fixed_array_deeper_lengths.len))
        {
            try self.pushErrorFmt(
                "FixedArray property '{s}' cannot be expanded: the lengths and element type of its nested levels are not all known",
                .{prop.name},
            );
            return null;
        }
        return try self.buildMeta(
            prop.name,
            prop.fixed_array_length,
            prop.fixed_array_element,
            prop.fixed_array_nested_length,
            prop.fixed_array_leaf,
            prop.fixed_array_deeper_lengths,
        );
    }

    fn buildMeta(
        self: *Ctx,
        root_name: []const u8,
        length: u32,
        element: RunarType,
        nested_length: u32,
        leaf: RunarType,
        deeper_lengths: []const u32,
    ) error{OutOfMemory}!*ArrayMeta {
        const meta = try self.allocator.create(ArrayMeta);
        var slot_names = try self.allocator.alloc([]const u8, length);
        for (0..length) |i| {
            slot_names[i] = try std.fmt.allocPrint(self.allocator, "{s}__{d}", .{ root_name, i });
        }

        const slot_is_array = (element == .fixed_array) and nested_length > 0;
        meta.* = .{
            .root_name = root_name,
            .length = length,
            .element = element,
            .slot_names = slot_names,
            .slot_is_array = slot_is_array,
            .nested_length = nested_length,
            .nested = null,
        };

        if (slot_is_array) {
            var nested_map: std.StringHashMapUnmanaged(*ArrayMeta) = .empty;
            for (slot_names) |slot| {
                // D12: the inner arrays hold the declared leaf type (it used
                // to be hard-coded `bigint`, which refused every nested
                // ByteString-family initializer the TS reference accepts).
                // `buildMetaFromProp` refuses a leaf the parser did not record.
                // F-0210: the levels below the second, one per recursion.
                const sub = if (deeper_lengths.len > 0)
                    try self.buildMeta(slot, nested_length, .fixed_array, deeper_lengths[0], leaf, deeper_lengths[1..])
                else
                    try self.buildMeta(slot, nested_length, leaf, 0, .unknown, &.{});
                try nested_map.put(self.allocator, slot, sub);
                try self.synthetic_arrays.put(self.allocator, slot, sub);
            }
            meta.nested = nested_map;
        }
        return meta;
    }

    // ------------------------------------------------------------------
    // Property rewrite (initializer distribution)
    // ------------------------------------------------------------------

    fn rewriteProperties(self: *Ctx, contract: ContractNode) ![]PropertyNode {
        var out: std.ArrayListUnmanaged(PropertyNode) = .empty;
        for (contract.properties) |prop| {
            if (prop.type_info != .fixed_array) {
                try out.append(self.allocator, prop);
                continue;
            }
            const meta = self.array_map.get(prop.name) orelse continue;

            // Distribute array literal initializer if present.
            const init_elements = try self.extractArrayLiteral(prop, meta);
            // F-098 (R35): `@embedAlways` on a FixedArray propagates to every slot.
            try self.expandMeta(&out, meta, prop.readonly, init_elements, &.{}, prop.embed_always);
        }
        return try out.toOwnedSlice(self.allocator);
    }

    fn extractArrayLiteral(self: *Ctx, prop: PropertyNode, meta: *ArrayMeta) !?[]const Expression {
        if (prop.initializer == null) return null;
        const init_expr = prop.initializer.?;
        switch (init_expr) {
            .array_literal => |elems| {
                if (elems.len != meta.length) {
                    try self.pushErrorFmt(
                        "Initializer length {d} does not match FixedArray length {d} for property '{s}'",
                        .{ elems.len, meta.length, prop.name },
                    );
                    return null;
                }
                return elems;
            },
            else => {
                try self.pushErrorFmt(
                    "Property '{s}' of type FixedArray must use an array literal initializer",
                    .{prop.name},
                );
                return null;
            },
        }
    }

    fn expandMeta(
        self: *Ctx,
        out: *std.ArrayListUnmanaged(PropertyNode),
        meta: *ArrayMeta,
        readonly: bool,
        initializer: ?[]const Expression,
        parent_chain: []const SyntheticArrayLevel,
        embed_always: bool,
    ) !void {
        for (meta.slot_names, 0..) |slot, i| {
            const slot_init: ?Expression = if (initializer) |elems| elems[i] else null;

            // Build the chain for this level.
            const chain = try self.allocator.alloc(SyntheticArrayLevel, parent_chain.len + 1);
            @memcpy(chain[0..parent_chain.len], parent_chain);
            chain[parent_chain.len] = .{
                .base = meta.root_name,
                .index = @intCast(i),
                .length = meta.length,
            };

            if (meta.slot_is_array) {
                const sub = meta.nested.?.get(slot).?;
                var sub_init: ?[]const Expression = null;
                if (slot_init) |si| switch (si) {
                    .array_literal => |inner| {
                        if (inner.len != sub.length) {
                            try self.pushErrorFmt(
                                "Nested FixedArray initializer length {d} does not match expected length {d}",
                                .{ inner.len, sub.length },
                            );
                        } else {
                            sub_init = inner;
                        }
                    },
                    else => {
                        try self.pushError("Nested FixedArray element must be an array literal");
                    },
                };
                try self.expandMeta(out, sub, readonly, sub_init, chain, embed_always);
            } else {
                // N-133: the element-type check. typecheck's array-literal
                // branch never sees a property initializer -- it is consumed
                // here -- so before this every tier accepted
                // `FixedArray<bigint, 2> = [1n, true]` and emitted a DIFFERENT
                // program (the boolean became the number 1, a hex literal
                // became a byte string under OP_ADD).
                // F-0406: an array literal has no literal family, so the check
                // below never judged one in a scalar slot; the slot kept it as
                // an initializer ANF lowering cannot read, and silently became
                // a constructor parameter. (No `continue`: `chain` above is
                // owned by the property appended below, as on the nested
                // error path.)
                if (slot_init) |si| if (si == .array_literal) {
                    try self.pushErrorFmt(
                        "Property '{s}' initializer element {d} is an array literal, but the FixedArray element type is '{s}'",
                        .{ meta.root_name, i, typeDisplayName(meta.element) },
                    );
                };
                if (slot_init) |si| {
                    const want = familyOfElementType(meta.element);
                    const got = familyOfLiteral(si);
                    if (want != null and got != null and !std.mem.eql(u8, want.?, got.?)) {
                        try self.pushErrorFmt(
                            "Property '{s}' initializer element {d} is a {s} literal, but the FixedArray element type is '{s}'",
                            .{ meta.root_name, i, got.?, typeDisplayName(meta.element) },
                        );
                    }
                }

                try out.append(self.allocator, PropertyNode{
                    .name = slot,
                    .type_info = meta.element,
                    .readonly = readonly,
                    .initializer = slot_init,
                    .embed_always = embed_always,
                    .fixed_array_length = 0,
                    .fixed_array_element = .unknown,
                    .fixed_array_nested_length = 0,
                    .synthetic_array_chain = chain,
                });
            }
        }
    }

    // ------------------------------------------------------------------
    // Method / body rewrite
    // ------------------------------------------------------------------

    fn rewriteConstructor(self: *Ctx, ctor: ConstructorNode) !ConstructorNode {
        // Constructor body is a simple list of assignments. We rewrite the
        // values (in case they involve index accesses, unlikely but cheap)
        // and leave the targets alone. FixedArray properties never appear as
        // constructor assignment targets because they're initializer-only.
        var new_assigns = try self.allocator.alloc(types.AssignmentNode, ctor.assignments.len);
        for (ctor.assignments, 0..) |a, i| {
            new_assigns[i] = a;
            new_assigns[i].value = try self.rewriteExpressionSimple(a.value);
        }
        var new_super = try self.allocator.alloc(Expression, ctor.super_args.len);
        for (ctor.super_args, 0..) |sa, i| new_super[i] = try self.rewriteExpressionSimple(sa);
        // N-086: copy-then-overwrite, never a field list. The named-field form
        // dropped `body` (R-040's full constructor statement list), so an
        // author's `assert(...)` in a constructor vanished from the ANF as soon
        // as the contract also declared a FixedArray.
        var out = ctor;
        out.super_args = new_super;
        out.assignments = new_assigns;
        return out;
    }

    fn rewriteMethod(self: *Ctx, method: MethodNode) !MethodNode {
        // N-086: see `rewriteConstructor`. The named-field form dropped
        // `sighash_type`, so a method declaring `@sighash SINGLE|FORKID` on a
        // FixedArray contract silently reverted to the default ALL|FORKID —
        // after `sighash_validate` had already reasoned about the declared
        // mode. Copy-then-overwrite so a field added later cannot be lost.
        var out = method;
        out.body = try self.rewriteStatements(method.body);
        return out;
    }

    fn rewriteStatements(self: *Ctx, stmts: []const Statement) ExpandError![]Statement {
        var out: std.ArrayListUnmanaged(Statement) = .empty;
        for (stmts) |stmt| {
            const start = out.items.len;
            try self.rewriteStatementInto(&out, stmt);
            // N-467: every statement the expansion generates (hoisted index /
            // value, dispatch if-chain and its assignments) carries the
            // source statement's location, as in TS (03b-expand-fixed-arrays.ts).
            if (statementLoc(stmt)) |loc| {
                for (out.items[start..]) |*s| fillMissingLoc(s, loc);
            }
        }
        return try out.toOwnedSlice(self.allocator);
    }

    fn statementLoc(stmt: Statement) ?types.SourceLocation {
        return switch (stmt) {
            .const_decl => |d| d.source_loc,
            .let_decl => |d| d.source_loc,
            .assign => |a| a.source_loc,
            .if_stmt => |i| i.source_loc,
            .for_stmt => |f| f.source_loc,
            .assert_stmt => |a| a.source_loc,
            .expr_stmt => |e| e.source_loc,
            .return_stmt => |r| r.source_loc,
        };
    }

    fn fillMissingLoc(stmt: *Statement, loc: types.SourceLocation) void {
        switch (stmt.*) {
            .const_decl => |*d| if (d.source_loc == null) {
                d.source_loc = loc;
            },
            .let_decl => |*d| if (d.source_loc == null) {
                d.source_loc = loc;
            },
            .assign => |*a| if (a.source_loc == null) {
                a.source_loc = loc;
            },
            .assert_stmt => |*a| if (a.source_loc == null) {
                a.source_loc = loc;
            },
            .expr_stmt => |*e| if (e.source_loc == null) {
                e.source_loc = loc;
            },
            .if_stmt => |*i| {
                if (i.source_loc == null) i.source_loc = loc;
                for (i.then_body) |*s| fillMissingLoc(s, loc);
                if (i.else_body) |eb| for (eb) |*s| fillMissingLoc(s, loc);
            },
            .for_stmt, .return_stmt => {},
        }
    }

    fn rewriteStatementInto(self: *Ctx, out: *std.ArrayListUnmanaged(Statement), stmt: Statement) ExpandError!void {
        self.resetOrder();
        switch (stmt) {
            .const_decl => |d| {
                if (try self.tryRewriteReadAsStatements(out, d.value, .{ .identifier = d.name }, true, d.type_info)) {
                    return;
                }
                var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                const new_val = try self.rewriteExpression(&prelude, d.value);
                try out.appendSlice(self.allocator, prelude.items);
                var new_d = d;
                new_d.value = new_val;
                try out.append(self.allocator, .{ .const_decl = new_d });
            },
            .let_decl => |d| {
                if (d.value) |v| {
                    if (try self.tryRewriteReadAsStatements(out, v, .{ .identifier = d.name }, true, d.type_info)) {
                        return;
                    }
                    var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                    const new_val = try self.rewriteExpression(&prelude, v);
                    try out.appendSlice(self.allocator, prelude.items);
                    var new_d = d;
                    new_d.value = new_val;
                    try out.append(self.allocator, .{ .let_decl = new_d });
                } else {
                    try out.append(self.allocator, stmt);
                }
            },
            .assign => |a| {
                try self.rewriteAssign(out, a);
            },
            .if_stmt => |ifs| {
                var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                const new_cond = try self.rewriteExpression(&prelude, ifs.condition);
                try out.appendSlice(self.allocator, prelude.items);
                const new_then = try self.rewriteStatements(ifs.then_body);
                const new_else: ?[]Statement = if (ifs.else_body) |eb| try self.rewriteStatements(eb) else null;
                var new_if = ifs;
                new_if.condition = new_cond;
                new_if.then_body = new_then;
                new_if.else_body = new_else;
                try out.append(self.allocator, .{ .if_stmt = new_if });
            },
            .for_stmt => |fs| {
                // N-086: the named-field form supplied 6 of ForStmt's 9 fields,
                // dropping `inclusive`, `bound_is_const` and `update`.
                // `inclusive` is the byte-moving one: anf_lower computes
                // count = |bound - start| (+1 when inclusive), so a
                // `for (let i = 0n; i <= N; i++)` in a FixedArray contract
                // unrolled one iteration short of what the author wrote.
                var new_for = fs;
                new_for.body = try self.rewriteStatements(fs.body);
                try out.append(self.allocator, .{ .for_stmt = new_for });
            },
            .expr_stmt => |e| {
                // N-019 port (the tripwire in passes/typecheck.zig asked for
                // exactly this): `this.arr[idx]++` / `--` in STATEMENT position.
                //
                // The generic expression rewrite below turns `this.arr[idx]`
                // into a read-dispatch ternary, and both ANF lowering and the
                // mutates-state summary recognise an increment as a state
                // mutation ONLY when its operand is a bare property access.
                // Left alone, the new value is computed and DISCARDED: no
                // update_prop, `methodMutatesState` stays false, the method is
                // classified terminal, and the deployed script carries no
                // continuation covenant for a method that does mutate state.
                // That is the N-019 fund-loss defect, fixed in the other six
                // tiers by `4c062371`.
                //
                // Desugar to the assignment form, which already routes through
                // `rewriteIndexAssign`. Statement position discards the
                // expression's value, so prefix and postfix are equivalent here.
                if (incrementOnIndexAccess(e.expr)) |inc| {
                    // Resolve the ROOT of the chain, so a nested element
                    // (`this.grid[0][1]++`) desugars too; its immediate object
                    // `this.grid[0]` is not itself an array property.
                    var root = inc.ia.object;
                    while (root == .index_access) root = root.index_access.object;
                    if (self.tryResolveArrayBase(root) != null) {
                        try self.desugarIndexIncrement(out, inc.ia, inc.op, e.source_loc);
                        return;
                    }
                }
                var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                const new_e = try self.rewriteExpression(&prelude, e.expr);
                try out.appendSlice(self.allocator, prelude.items);
                var new_e_stmt = e;
                new_e_stmt.expr = new_e;
                try out.append(self.allocator, .{ .expr_stmt = new_e_stmt });
            },
            .assert_stmt => |a| {
                var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                const new_cond = try self.rewriteExpression(&prelude, a.condition);
                try out.appendSlice(self.allocator, prelude.items);
                var new_assert = a;
                new_assert.condition = new_cond;
                try out.append(self.allocator, .{ .assert_stmt = new_assert });
            },
            .return_stmt => |maybe| {
                if (maybe.value) |e| {
                    var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                    const new_e = try self.rewriteExpression(&prelude, e);
                    try out.appendSlice(self.allocator, prelude.items);
                    try out.append(self.allocator, .{ .return_stmt = .{ .value = new_e, .source_loc = maybe.source_loc } });
                } else {
                    try out.append(self.allocator, stmt);
                }
            },
        }
    }

    /// An `++` / `--` whose operand is an index access, with the operator
    /// folded to the equivalent binary op. Null for every other expression.
    fn incrementOnIndexAccess(expr: Expression) ?struct { ia: IndexAccess, op: types.BinOperator } {
        return switch (expr) {
            .increment => |inc| switch (inc.operand) {
                .index_access => |ia| .{ .ia = ia.*, .op = .add },
                else => null,
            },
            .decrement => |dec| switch (dec.operand) {
                .index_access => |ia| .{ .ia = ia.*, .op = .sub },
                else => null,
            },
            else => null,
        };
    }

    /// `this.arr[idx] <op>= 1` written as the assignment the rest of this pass
    /// already knows how to expand.
    ///
    /// The index is named ONCE, up front: the desugar mentions the element
    /// twice (read and write), and an impure index evaluated twice could pick
    /// two different slots. `rewriteIndexAssign` hoists its own copy too, but
    /// that copy happens after the value expression has been rewritten
    /// separately, so the stabilisation has to be here.
    fn desugarIndexIncrement(
        self: *Ctx,
        out: *std.ArrayListUnmanaged(Statement),
        ia: IndexAccess,
        op: types.BinOperator,
        source_loc: ?types.SourceLocation,
    ) ExpandError!void {
        var prelude: std.ArrayListUnmanaged(Statement) = .empty;
        // Rewrite BEFORE hoisting, as Go's `stabilizeIndexChain` does: an index
        // that is itself a FixedArray read has to become its dispatch form
        // before it is bound, or the binding would carry a read the rest of the
        // pipeline no longer knows how to lower. After this the index is always
        // pure, so `rewriteIndexAssign`'s own hoist is a no-op rather than a
        // second, different temporary.
        const rewritten_idx = try self.rewriteExpression(&prelude, ia.index);
        const stable_idx = try self.hoistIfImpure(&prelude, rewritten_idx, "idx");
        try out.appendSlice(self.allocator, prelude.items);

        var stable_ia = ia;
        stable_ia.index = stable_idx;

        const read = try self.allocator.create(IndexAccess);
        read.* = stable_ia;

        const one = try self.allocator.create(BinaryOp);
        one.* = .{
            .op = op,
            .left = .{ .index_access = read },
            .right = .{ .literal_int = 1 },
            // D12 FE-F1: typecheck already required a bigint operand for ++/--.
            .operand_type = .numeric,
        };

        try self.rewriteIndexAssign(out, stable_ia, .{ .binary_op = one }, source_loc);
    }

    fn rewriteAssign(
        self: *Ctx,
        out: *std.ArrayListUnmanaged(Statement),
        a: Assign,
    ) !void {
        // Case 1: index-target assignment — `this.arr[idx] = value`.
        if (a.index_target) |ia_ptr| {
            try self.rewriteIndexAssign(out, ia_ptr.*, a.value, a.source_loc);
            return;
        }

        // Case 2: whole-array reassignment. Not allowed outside initializers.
        if (self.array_map.contains(a.target)) {
            try self.pushErrorFmt(
                "cannot reassign entire FixedArray property '{s}' (only element writes are supported)",
                .{a.target},
            );
            return;
        }

        // Case 3: the whole RHS is a runtime-index element read — take the
        // STATEMENT form, as the other six tiers do. Go's `rewriteAssignmentStmt`
        // runs this for both an `Identifier` and a `PropertyAccessExpr` target
        // (`compilers/go/frontend/expand_fixed_arrays.go`); this tier ran it for
        // neither, because `rewriteAssign` never called the helper at all — only
        // the `const` / `let` declaration arms did. So `v = this.cells[i]` and
        // `this.out = this.cells[i]` both fell through to `rewriteExpression`'s
        // ternary and came out 8 bytes short of every peer (N-114).
        //
        // `Assign.target` is a bare name for both shapes; `target_is_property`
        // is the only thing that distinguishes `this.out = ..` from a local
        // `out = ..`, so it is what selects the target expression here.
        const read_target: Expression = if (a.target_is_property)
            .{ .property_access = .{ .object = "this", .property = a.target } }
        else
            .{ .identifier = a.target };
        if (try self.tryRewriteReadAsStatements(out, a.value, read_target, false, null)) {
            return;
        }

        // Case 4: plain property or local assignment. Rewrite RHS and keep.
        var prelude: std.ArrayListUnmanaged(Statement) = .empty;
        const new_val = try self.rewriteExpression(&prelude, a.value);
        try out.appendSlice(self.allocator, prelude.items);
        // N-086 copy-then-overwrite, with ONE deliberate reset: `index_target`
        // must be null by the time ANF lowering runs, and this arm is only
        // reached when the statement had none. Spelling it out keeps the reset
        // intentional rather than an omission.
        var new_assign = a;
        new_assign.value = new_val;
        new_assign.index_target = null;
        try out.append(self.allocator, .{ .assign = new_assign });
    }

    fn rewriteIndexAssign(
        self: *Ctx,
        out: *std.ArrayListUnmanaged(Statement),
        ia: IndexAccess,
        value: Expression,
        source_loc: ?types.SourceLocation,
    ) !void {
        // Try the nested literal chain first — writes `this.grid[0][1] = v`
        // resolve to a single `grid__0__1 = v` assignment.
        const chain = try self.tryResolveLiteralIndexChain(ia);
        switch (chain) {
            .ok => |name| {
                var prelude: std.ArrayListUnmanaged(Statement) = .empty;
                const new_val = try self.rewriteExpression(&prelude, value);
                try out.appendSlice(self.allocator, prelude.items);
                try out.append(self.allocator, .{ .assign = .{
                    .target = name,
                    .value = new_val,
                    .source_loc = source_loc,
                    // The synthesised leaf IS a contract property — this
                    // statement only exists because the source wrote
                    // `this.<arr>[..] = v`. Dropping the flag made the write
                    // look like a local rebind to `methodMutatesState`, which
                    // keys STRICTLY on it, so a state-writing method was
                    // classified terminal and the deployed script carried no
                    // continuation covenant at all (N-059).
                    .target_is_property = true,
                } });
                return;
            },
            .out_of_range => return,
            .not_applicable => {},
        }

        const base_name = self.tryResolveArrayBase(ia.object) orelse {
            // `this.grid[1n][i] = v` / `this.grid[i][j] = v`: the object is itself
            // an index chain rooted on a FixedArray. Rewriting it reports a
            // runtime first-level index; a literal first level resolves to the
            // synthetic sub-array `grid__1`, which cannot be indexed at runtime.
            // Without this the statement was dropped here with no diagnostic
            // (N-036).
            const errors_before = self.errors.items.len;
            var scratch: std.ArrayListUnmanaged(Statement) = .empty;
            const new_obj = try self.rewriteExpression(&scratch, ia.object);
            if (new_obj == .property_access and self.synthetic_arrays.contains(new_obj.property_access.property)) {
                // F-0210: `this.cube[0][1] = v` on three levels names a whole
                // sub-array, as `this.grid[0] = v` does on two.
                try self.pushError(if (asLiteralIndex(ia.index) != null)
                    "Cannot assign to a nested FixedArray sub-array as a whole"
                else
                    "Runtime index assignment on a nested FixedArray is not supported");
            }
            // F-0210: the statement is not emitted, so this path must refuse.
            // A dropped element write leaves a method without a continuation.
            if (self.errors.items.len == errors_before) {
                try self.pushError("Index assignment target is not an element of a FixedArray property");
            }
            return;
        };
        const meta = self.array_map.get(base_name) orelse self.synthetic_arrays.get(base_name).?;

        var prelude: std.ArrayListUnmanaged(Statement) = .empty;
        // Source order is index THEN value, but the value is rewritten first
        // so hoisted names are allocated as before; for the N-048 order checks
        // the value's nested reads are judged as if the target index had
        // already been evaluated. The target index itself is evaluated first.
        self.order_effect = exprHasEffect(self.methods, ia.index);
        self.order_read = exprHasRead(ia.index);
        const new_val = try self.rewriteExpression(&prelude, value);
        self.resetOrder();
        const new_idx = try self.rewriteExpression(&prelude, ia.index);

        // F-0535: a literal too wide for i64 is still a literal index, and
        // always out of range.
        if (asOversizeLiteralIndex(new_idx)) |big| {
            try self.pushErrorFmt(
                "Index {s}{s} is out of range for FixedArray of length {d}",
                .{ big.sign, big.digits, meta.length },
            );
            return;
        }

        // Literal index — direct assignment.
        if (asLiteralIndex(new_idx)) |lit| {
            if (lit < 0 or lit >= meta.length) {
                try self.pushErrorFmt(
                    "Index {d} is out of range for FixedArray of length {d}",
                    .{ lit, meta.length },
                );
                return;
            }
            if (meta.slot_is_array) {
                try self.pushError("Cannot assign to a nested FixedArray sub-array as a whole");
                return;
            }
            try out.appendSlice(self.allocator, prelude.items);
            try out.append(self.allocator, .{ .assign = .{
                .target = meta.slot_names[@intCast(lit)],
                .value = new_val,
                .source_loc = source_loc,
                // See the nested-chain site above: the slot is a property.
                .target_is_property = true,
            } });
            return;
        }

        if (meta.slot_is_array) {
            try self.pushError("Runtime index assignment on a nested FixedArray is not supported");
            return;
        }

        // A side-effecting value is hoisted to `__val_K` in front of the
        // dispatch, which reads a pure (unhoisted) index only afterwards: that
        // would move the value's effect ahead of the index read (N-048).
        if (isPureReference(new_idx) and exprHasEffect(self.methods, value)) {
            try self.pushError(HOIST_ORDER_DIAGNOSTIC);
        }

        // Runtime index — dispatch if-chain with assert(false) terminator.
        const idx_ref = try self.hoistIfImpure(&prelude, new_idx, "idx");
        const val_ref = try self.hoistIfImpure(&prelude, new_val, "val");
        try out.appendSlice(self.allocator, prelude.items);
        const dispatch = try self.buildWriteDispatchIf(meta, idx_ref, val_ref);
        try out.append(self.allocator, dispatch);
    }

    // ------------------------------------------------------------------
    // Expression rewrite
    // ------------------------------------------------------------------

    /// Simpler form used outside of statement contexts — no statement-form
    /// hoisting. Mostly used for constructor args and super-call args.
    fn rewriteExpressionSimple(self: *Ctx, expr: Expression) ExpandError!Expression {
        self.resetOrder();
        var prelude: std.ArrayListUnmanaged(Statement) = .empty;
        return try self.rewriteExpression(&prelude, expr);
    }

    fn rewriteExpression(
        self: *Ctx,
        prelude: *std.ArrayListUnmanaged(Statement),
        expr: Expression,
    ) ExpandError!Expression {
        switch (expr) {
            .index_access => |ia| return try self.rewriteIndexAccess(prelude, ia.*),
            .binary_op => |bo| {
                // parse_ts models `x = y` as an expression-level BinaryOp with op == eq?
                // No — TS parser translates assignments to statement-level Assign.
                // So we only need to recurse.
                const new_bo = try self.allocator.create(BinaryOp);
                new_bo.* = bo.*;
                new_bo.left = try self.rewriteExpression(prelude, bo.left);
                // spec §3.7: the right operand of && / || is conditional.
                const short_circuit = bo.op == .and_op or bo.op == .or_op;
                if (short_circuit) self.order_cond += 1;
                new_bo.right = try self.rewriteExpression(prelude, bo.right);
                if (short_circuit) self.order_cond -= 1;
                return .{ .binary_op = new_bo };
            },
            .unary_op => |uo| {
                const new_uo = try self.allocator.create(UnaryOp);
                new_uo.* = uo.*;
                new_uo.operand = try self.rewriteExpression(prelude, uo.operand);
                return .{ .unary_op = new_uo };
            },
            .call => |ce| {
                var new_args = try self.allocator.alloc(Expression, ce.args.len);
                for (ce.args, 0..) |arg, i| new_args[i] = try self.rewriteExpression(prelude, arg);
                const new_call = try self.allocator.create(CallExpr);
                // N-086: `.*` copy, not a field list. The field list dropped
                // `asm_return_type`, which is what tells ANF lowering an
                // `asm<ByteString>(...)` value is byte-typed — so `a + a`
                // lowered to OP_ADD instead of OP_CAT.
                new_call.* = ce.*;
                new_call.args = new_args;
                // F-0412: a bare call that names a contract method is a method
                // call (ANF lowering resolves it so), and may write state.
                if (isContractMethod(self.methods, ce.callee)) self.order_effect = true;
                return .{ .call = new_call };
            },
            .method_call => |mc| {
                var new_args = try self.allocator.alloc(Expression, mc.args.len);
                for (mc.args, 0..) |arg, i| new_args[i] = try self.rewriteExpression(prelude, arg);
                // A method call (output intrinsic, inlined private method that
                // may write state) is a side effect; a `.call` names a
                // built-in function and is not.
                self.order_effect = true;
                const new_mc = try self.allocator.create(MethodCall);
                new_mc.* = mc.*;
                new_mc.args = new_args;
                return .{ .method_call = new_mc };
            },
            .ternary => |t| {
                const new_t = try self.allocator.create(Ternary);
                new_t.* = t.*;
                new_t.condition = try self.rewriteExpression(prelude, t.condition);
                self.order_cond += 1;
                new_t.then_expr = try self.rewriteExpression(prelude, t.then_expr);
                new_t.else_expr = try self.rewriteExpression(prelude, t.else_expr);
                self.order_cond -= 1;
                return .{ .ternary = new_t };
            },
            .array_literal => |elems| {
                var new_elems = try self.allocator.alloc(Expression, elems.len);
                for (elems, 0..) |e, i| new_elems[i] = try self.rewriteExpression(prelude, e);
                return .{ .array_literal = new_elems };
            },
            .increment => |iv| {
                try self.rejectArrayElementMutationInExpression(iv.operand, "++");
                const new_iv = try self.allocator.create(IncrementExpr);
                new_iv.* = iv.*;
                new_iv.operand = try self.rewriteExpression(prelude, iv.operand);
                self.order_effect = true;
                return .{ .increment = new_iv };
            },
            .decrement => |dv| {
                try self.rejectArrayElementMutationInExpression(dv.operand, "--");
                const new_dv = try self.allocator.create(DecrementExpr);
                new_dv.* = dv.*;
                new_dv.operand = try self.rewriteExpression(prelude, dv.operand);
                self.order_effect = true;
                return .{ .decrement = new_dv };
            },
            .identifier, .property_access => {
                self.order_read = true;
                return expr;
            },
            else => return expr,
        }
    }

    /// Rewrite a runtime FixedArray index and hoist it if impure, refusing the
    /// hoist when it would change evaluation order (N-048). The binding lands
    /// in front of the whole statement, so it is refused when the read sits in
    /// a conditionally-evaluated operand, when an earlier part of the statement
    /// already had a side effect, or when the index's own side effect would
    /// move ahead of an earlier read. The AST has no let-expression, so
    /// binding the index at the read's own position is not expressible here.
    fn rewriteAndHoistIndex(
        self: *Ctx,
        prelude: *std.ArrayListUnmanaged(Statement),
        index: Expression,
    ) ExpandError!Expression {
        const effect_before = self.order_effect;
        const read_before = self.order_read;
        const rewritten = try self.rewriteExpression(prelude, index);
        if (!isPureReference(rewritten)) {
            const effect_in_index = self.order_effect and !effect_before;
            if (self.order_cond > 0 or effect_before or (effect_in_index and read_before)) {
                try self.pushError(HOIST_ORDER_DIAGNOSTIC);
            }
        }
        return try self.hoistIfImpure(prelude, rewritten, "idx");
    }

    /// Reject `this.arr[idx]++` used for its VALUE rather than as a statement.
    ///
    /// Statement position is desugared to an assignment by
    /// `desugarIndexIncrement`; expression position cannot be, because the
    /// increment lowering has no way to write back through a read-dispatch
    /// chain. Silently dropping the write is the dangerous outcome — that is
    /// N-019 — so this refuses instead. Mirrors Go's
    /// `rejectArrayElementMutationInExpression`.
    fn rejectArrayElementMutationInExpression(
        self: *Ctx,
        operand: Expression,
        comptime op: []const u8,
    ) ExpandError!void {
        var base = operand;
        var saw_index = false;
        while (true) {
            switch (base) {
                .index_access => |ia| {
                    saw_index = true;
                    base = ia.object;
                },
                else => break,
            }
        }
        if (!saw_index) return;
        if (self.tryResolveArrayBase(base) == null) return;
        try self.pushError(
            "`" ++ op ++ "` on a FixedArray element is only supported as a statement; " ++
                "assign the result explicitly instead",
        );
    }

    /// Rewrite `this.<arr>[idx]` as a read. If the object is not a known array
    /// property, recurse into sub-expressions unchanged.
    fn rewriteIndexAccess(
        self: *Ctx,
        prelude: *std.ArrayListUnmanaged(Statement),
        ia: IndexAccess,
    ) ExpandError!Expression {
        // Try to resolve a fully-literal chain like `this.grid[0][1]` to
        // the flat synthetic leaf name `grid__0__1`.
        const literal_chain = try self.tryResolveLiteralIndexChain(ia);
        switch (literal_chain) {
            .ok => |name| {
                self.order_read = true;
                return .{ .property_access = .{ .object = "this", .property = name } };
            },
            .out_of_range => return .{ .literal_int = 0 },
            .not_applicable => {},
        }

        // Single-level base.
        const base_name = self.tryResolveArrayBase(ia.object);
        if (base_name == null) {
            // Not a fixed-array property; recurse.
            const new_obj = try self.rewriteExpression(prelude, ia.object);
            const new_idx = try self.rewriteExpression(prelude, ia.index);
            // `this.grid[1n][i]`: the literal outer hop has become the synthetic
            // sub-array `grid__1`, and indexing it at runtime has no slot to
            // address. Refuse here rather than in stack lowering (N-036).
            if (new_obj == .property_access and self.synthetic_arrays.contains(new_obj.property_access.property)) {
                try self.pushError("Runtime index access on a nested FixedArray is not supported");
                return .{ .literal_int = 0 };
            }
            const new_ia = try self.allocator.create(IndexAccess);
            new_ia.* = ia;
            new_ia.object = new_obj;
            new_ia.index = new_idx;
            return .{ .index_access = new_ia };
        }

        const meta = self.array_map.get(base_name.?) orelse self.synthetic_arrays.get(base_name.?).?;

        // F-0535: see asOversizeLiteralIndex.
        if (asOversizeLiteralIndex(ia.index)) |big| {
            try self.pushErrorFmt(
                "Index {s}{s} is out of range for FixedArray of length {d}",
                .{ big.sign, big.digits, meta.length },
            );
            return .{ .literal_int = 0 };
        }

        if (asLiteralIndex(ia.index)) |lit| {
            self.order_read = true;
            if (lit < 0 or lit >= meta.length) {
                try self.pushErrorFmt(
                    "Index {d} is out of range for FixedArray of length {d}",
                    .{ lit, meta.length },
                );
                return .{ .literal_int = 0 };
            }
            return .{ .property_access = .{ .object = "this", .property = meta.slot_names[@intCast(lit)] } };
        }

        // Runtime index — nested arrays not supported here.
        if (meta.slot_is_array) {
            try self.pushError("Runtime index access on a nested FixedArray is not supported");
            return .{ .literal_int = 0 };
        }

        const idx_ref = try self.rewriteAndHoistIndex(prelude, ia.index);
        self.order_read = true;
        return try self.buildReadDispatchTernary(meta, idx_ref);
    }

    /// Statement-form dispatch for `const v = this.board[i]` and `v = this.board[i]`.
    /// Emits prelude + a `let v = board__{N-1}` fallback + if-chain into `out`.
    /// Returns true if the rewrite applied; false if the caller should fall
    /// back to the expression form.
    fn tryRewriteReadAsStatements(
        self: *Ctx,
        out: *std.ArrayListUnmanaged(Statement),
        init_expr: Expression,
        target: Expression,
        is_decl: bool,
        decl_type: ?RunarType,
    ) !bool {
        if (init_expr != .index_access) return false;
        const ia = init_expr.index_access.*;
        const base_name = self.tryResolveArrayBase(ia.object) orelse return false;
        const meta = self.array_map.get(base_name) orelse self.synthetic_arrays.get(base_name) orelse return false;
        if (asLiteralIndex(ia.index) != null) return false;
        // F-0535: the expression form reports an oversize literal index.
        if (asOversizeLiteralIndex(ia.index) != null) return false;
        if (meta.slot_is_array) return false;

        var prelude: std.ArrayListUnmanaged(Statement) = .empty;
        const raw_idx = try self.rewriteAndHoistIndex(&prelude, ia.index);
        // F-0168: only a dispatch (length >= 2) compares the index, so the
        // copy is made only then; a length-1 read keeps its bare index.
        const idx_ref = if (meta.length >= 2) try self.hoistIfNamesTarget(&prelude, raw_idx, target) else raw_idx;

        try out.appendSlice(self.allocator, prelude.items);

        const n = meta.length;
        const fallback = Expression{ .property_access = .{ .object = "this", .property = meta.slot_names[n - 1] } };

        // Emit the fallback declaration / assignment.
        switch (target) {
            .identifier => |tname| {
                if (is_decl) {
                    // `let v = board__{N-1}` — Zig Assign can't take a property_access
                    // target, and let_decl is the declaration shape. The binding must
                    // be mutable for subsequent dispatch assignments to be legal.
                    try out.append(self.allocator, .{ .let_decl = .{
                        .name = tname,
                        .type_info = decl_type,
                        .value = fallback,
                    } });
                } else {
                    try out.append(self.allocator, .{ .assign = .{ .target = tname, .value = fallback } });
                }
            },
            .property_access => {
                // N-114: this arm used to `return false` on the claim that a
                // property target "is not representable as a Zig Assign (which
                // is name-only)". That was stale. `types.Assign` carries
                // `target_is_property`, and `makeTargetAssign` — the helper
                // twelve lines below, already used for every dispatch-arm
                // assignment in this same function — builds exactly that
                // shape. Bailing out sent `this.out = this.cells[i]` down the
                // ternary while every peer tier took the statement form, and
                // the resulting script was 8 bytes shorter than all six.
                //
                // `is_decl` is unreachable here: a declaration's target is
                // always an identifier (see the two `.const_decl` / `.let_decl`
                // call sites), so there is no `let this.x = ...` shape to build.
                try out.append(self.allocator, try self.makeTargetAssign(target, fallback));
            },
            else => return false,
        }

        // Build a tail-recursive if-chain for i = N-2 down to 0.
        if (n >= 2) {
            var i: usize = n - 1;
            var tail_else: ?[]Statement = null;
            while (i > 0) {
                i -= 1;
                const slot = meta.slot_names[i];
                const cond = try self.makeIdxEq(idx_ref, @intCast(i));
                const assign_stmt = try self.makeTargetAssign(target, .{ .property_access = .{ .object = "this", .property = slot } });
                const then_body = try self.allocator.alloc(Statement, 1);
                then_body[0] = assign_stmt;
                const if_stmt = types.IfStmt{
                    .condition = cond,
                    .then_body = then_body,
                    .else_body = tail_else,
                };
                const wrapped = try self.allocator.alloc(Statement, 1);
                wrapped[0] = .{ .if_stmt = if_stmt };
                tail_else = wrapped;
            }
            if (tail_else) |te| try out.appendSlice(self.allocator, te);
        }

        return true;
    }

    fn makeIdxEq(self: *Ctx, idx_ref: Expression, lit: i64) !Expression {
        const bo = try self.allocator.create(BinaryOp);
        // D12 FE-F1: index vs a bigint literal.
        bo.* = .{ .op = .eq, .left = try self.cloneExpr(idx_ref), .right = .{ .literal_int = lit }, .operand_type = .numeric };
        return .{ .binary_op = bo };
    }

    fn makeTargetAssign(self: *Ctx, target: Expression, value: Expression) !Statement {
        switch (target) {
            .identifier => |name| return .{ .assign = .{ .target = name, .value = value } },
            .property_access => |pa| return .{ .assign = .{ .target = pa.property, .value = value, .target_is_property = true } },
            else => {
                try self.pushError("unsupported assignment target in FixedArray rewrite");
                return .{ .expr_stmt = .{ .expr = .{ .literal_int = 0 } } };
            },
        }
    }

    fn buildReadDispatchTernary(
        self: *Ctx,
        meta: *ArrayMeta,
        idx_ref: Expression,
    ) ExpandError!Expression {
        // Tail: last slot.
        var chain: Expression = .{ .property_access = .{ .object = "this", .property = meta.slot_names[meta.length - 1] } };
        if (meta.length < 2) return chain;
        var i: usize = meta.length - 1;
        while (i > 0) {
            i -= 1;
            const slot = meta.slot_names[i];
            const cond = try self.makeIdxEq(idx_ref, @intCast(i));
            const branch: Expression = .{ .property_access = .{ .object = "this", .property = slot } };
            const t = try self.allocator.create(Ternary);
            t.* = .{
                .condition = cond,
                .then_expr = branch,
                .else_expr = chain,
            };
            chain = .{ .ternary = t };
        }
        return chain;
    }

    /// Rewrite `this.board[expr] = v` into a cascaded if/else chain with a
    /// final `assert(false)`. The parser places these writes in a context we
    /// must recognise — in the Zig AST they appear as an `expr_stmt`
    /// containing a BinaryOp? Or via a dedicated Assign? Look at parse_ts
    /// behaviour for the exact shape.
    fn buildWriteDispatchIf(
        self: *Ctx,
        meta: *ArrayMeta,
        idx_ref: Expression,
        val_ref: Expression,
    ) !Statement {
        // Build from tail toward head.
        const assert_false_stmt = Statement{ .assert_stmt = .{
            .condition = .{ .literal_bool = false },
            .message = null,
        } };
        var tail = try self.allocator.alloc(Statement, 1);
        tail[0] = assert_false_stmt;
        var i: usize = meta.length;
        while (i > 0) {
            i -= 1;
            const slot = meta.slot_names[i];
            const cond = try self.makeIdxEq(idx_ref, @intCast(i));
            const branch_assign = Statement{ .assign = .{
                .target = slot,
                .value = try self.cloneExpr(val_ref),
                // Each dispatch arm writes a synthesised property slot, so it
                // must carry the property flag for the same reason the
                // literal-index sites above do (N-059).
                .target_is_property = true,
            } };
            const then_body = try self.allocator.alloc(Statement, 1);
            then_body[0] = branch_assign;
            const if_stmt = types.IfStmt{
                .condition = cond,
                .then_body = then_body,
                .else_body = tail,
            };
            const wrapped = try self.allocator.alloc(Statement, 1);
            wrapped[0] = .{ .if_stmt = if_stmt };
            tail = wrapped;
        }
        return tail[0];
    }

    // ------------------------------------------------------------------
    // Chain resolution (nested literal index chains)
    // ------------------------------------------------------------------

    const ChainResult = union(enum) {
        ok: []const u8,
        out_of_range,
        not_applicable,
    };

    fn tryResolveLiteralIndexChain(self: *Ctx, ia: IndexAccess) !ChainResult {
        // Walk inward, collecting literal indices innermost first.
        var literals: std.ArrayListUnmanaged(i64) = .empty;
        defer literals.deinit(self.allocator);

        var cursor: Expression = .{ .index_access = blk: {
            const p = try self.allocator.create(IndexAccess);
            p.* = ia;
            break :blk p;
        } };
        while (cursor == .index_access) {
            const inner = cursor.index_access.*;
            const lit = asLiteralIndex(inner.index) orelse return .not_applicable;
            try literals.append(self.allocator, lit);
            cursor = inner.object;
        }
        if (cursor != .property_access) return .not_applicable;
        const pa = cursor.property_access;
        if (!std.mem.eql(u8, pa.object, "this")) return .not_applicable;
        const root_meta = self.array_map.get(pa.property) orelse return .not_applicable;

        // Reverse to outermost-first.
        std.mem.reverse(i64, literals.items);

        var meta: *ArrayMeta = root_meta;
        var level: usize = 0;
        while (level < literals.items.len) : (level += 1) {
            const idx = literals.items[level];
            if (idx < 0 or idx >= meta.length) {
                try self.pushErrorFmt(
                    "Index {d} is out of range for FixedArray of length {d}",
                    .{ idx, meta.length },
                );
                return .out_of_range;
            }
            const slot = meta.slot_names[@intCast(idx)];
            if (level == literals.items.len - 1) {
                if (meta.slot_is_array) return .not_applicable;
                return .{ .ok = slot };
            }
            if (!meta.slot_is_array) return .not_applicable;
            meta = meta.nested.?.get(slot).?;
        }
        return .not_applicable;
    }

    fn tryResolveArrayBase(self: *Ctx, obj: Expression) ?[]const u8 {
        if (obj == .property_access) {
            const pa = obj.property_access;
            if (self.array_map.contains(pa.property)) return pa.property;
            if (self.synthetic_arrays.contains(pa.property)) return pa.property;
        }
        return null;
    }

    /// F-0168: copy a bare identifier or property index into a fresh
    /// `__idx_K` when it names the target of a statement-form read. The
    /// fallback assignment writes the target before the dispatch compares the
    /// index, so `x = this.arr[x]` and `this.st = this.next[this.st]` would
    /// compare the overwritten value, and a shadowing `const x = this.arr[x]`
    /// the new binding. Mirrors the TS reference.
    fn hoistIfNamesTarget(
        self: *Ctx,
        prelude: *std.ArrayListUnmanaged(Statement),
        idx_ref: Expression,
        target: Expression,
    ) !Expression {
        const same = switch (idx_ref) {
            .identifier => |a| target == .identifier and std.mem.eql(u8, a, target.identifier),
            .property_access => |a| target == .property_access and std.mem.eql(u8, a.property, target.property_access.property),
            else => false,
        };
        if (!same) return idx_ref;
        const name = try self.freshName("idx");
        try prelude.append(self.allocator, .{ .const_decl = .{
            .name = name,
            .type_info = null,
            .value = idx_ref,
        } });
        return .{ .identifier = name };
    }

    fn hoistIfImpure(
        self: *Ctx,
        prelude: *std.ArrayListUnmanaged(Statement),
        expr: Expression,
        comptime tag: []const u8,
    ) !Expression {
        if (isPureReference(expr)) return expr;
        const name = try self.freshName(tag);
        try prelude.append(self.allocator, .{ .const_decl = .{
            .name = name,
            .type_info = null,
            .value = expr,
        } });
        return .{ .identifier = name };
    }

    fn cloneExpr(self: *Ctx, expr: Expression) ExpandError!Expression {
        switch (expr) {
            .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier, .property_access => return expr,
            .binary_op => |bo| {
                const new_bo = try self.allocator.create(BinaryOp);
                new_bo.* = bo.*;
                new_bo.left = try self.cloneExpr(bo.left);
                new_bo.right = try self.cloneExpr(bo.right);
                return .{ .binary_op = new_bo };
            },
            .unary_op => |uo| {
                const new_uo = try self.allocator.create(UnaryOp);
                new_uo.* = uo.*;
                new_uo.operand = try self.cloneExpr(uo.operand);
                return .{ .unary_op = new_uo };
            },
            .call => |ce| {
                var new_args = try self.allocator.alloc(Expression, ce.args.len);
                for (ce.args, 0..) |a, i| new_args[i] = try self.cloneExpr(a);
                const new_call = try self.allocator.create(CallExpr);
                // N-086: `.*` copy, not a field list. The field list dropped
                // `asm_return_type`, which is what tells ANF lowering an
                // `asm<ByteString>(...)` value is byte-typed — so `a + a`
                // lowered to OP_ADD instead of OP_CAT.
                new_call.* = ce.*;
                new_call.args = new_args;
                return .{ .call = new_call };
            },
            .method_call => |mc| {
                var new_args = try self.allocator.alloc(Expression, mc.args.len);
                for (mc.args, 0..) |a, i| new_args[i] = try self.cloneExpr(a);
                const new_mc = try self.allocator.create(MethodCall);
                new_mc.* = mc.*;
                new_mc.args = new_args;
                return .{ .method_call = new_mc };
            },
            .ternary => |t| {
                const new_t = try self.allocator.create(Ternary);
                new_t.* = t.*;
                new_t.condition = try self.cloneExpr(t.condition);
                new_t.then_expr = try self.cloneExpr(t.then_expr);
                new_t.else_expr = try self.cloneExpr(t.else_expr);
                return .{ .ternary = new_t };
            },
            .index_access => |ia| {
                const new_ia = try self.allocator.create(IndexAccess);
                new_ia.* = ia.*;
                new_ia.object = try self.cloneExpr(ia.object);
                new_ia.index = try self.cloneExpr(ia.index);
                return .{ .index_access = new_ia };
            },
            .increment => |iv| {
                const new_iv = try self.allocator.create(IncrementExpr);
                new_iv.* = iv.*;
                new_iv.operand = try self.cloneExpr(iv.operand);
                return .{ .increment = new_iv };
            },
            .decrement => |dv| {
                const new_dv = try self.allocator.create(DecrementExpr);
                new_dv.* = dv.*;
                new_dv.operand = try self.cloneExpr(dv.operand);
                return .{ .decrement = new_dv };
            },
            .array_literal => |elems| {
                var new_elems = try self.allocator.alloc(Expression, elems.len);
                for (elems, 0..) |e, i| new_elems[i] = try self.cloneExpr(e);
                return .{ .array_literal = new_elems };
            },
        }
    }
};

// ============================================================================
// Stateless helpers
// ============================================================================

fn asLiteralIndex(expr: Expression) ?i64 {
    switch (expr) {
        .literal_int => |v| return v,
        .unary_op => |uo| {
            if (uo.op == .negate and uo.operand == .literal_int) return -uo.operand.literal_int;
        },
        else => {},
    }
    return null;
}

/// F-0535: an integer literal too wide for i64 parses as `.literal_bigint`
/// (decimal text, optionally signed). `asLiteralIndex` does not see it, so such
/// an index used to take the runtime-index path, whose read dispatch falls back
/// to the last slot. Every FixedArray length fits in i64, so this literal is
/// always out of range; the result is its text for the shared diagnostic.
const OversizeIndex = struct { sign: []const u8, digits: []const u8 };

fn asOversizeLiteralIndex(expr: Expression) ?OversizeIndex {
    switch (expr) {
        .literal_bigint => |text| return splitSign(text, false),
        .unary_op => |uo| {
            if (uo.op == .negate and uo.operand == .literal_bigint) return splitSign(uo.operand.literal_bigint, true);
        },
        else => {},
    }
    return null;
}

fn splitSign(text: []const u8, negate: bool) OversizeIndex {
    const neg_text = text.len > 0 and text[0] == '-';
    const digits = if (neg_text) text[1..] else text;
    return .{ .sign = if (neg_text != negate) "-" else "", .digits = digits };
}

/// N-048: the one diagnostic every tier emits when hoisting a computed
/// FixedArray index would reorder evaluation. Shared verbatim with the TS
/// reference.
const HOIST_ORDER_DIAGNOSTIC = "FixedArray index would be evaluated out of source order: hoisting it " ++
    "would move it past an earlier side effect in the same statement, move " ++
    "its own side effect past an earlier read, or lift it out of a " ++
    "conditionally-evaluated operand of &&, || or ?:. Compute the index into " ++
    "a local variable in a separate statement first";

/// Syntactic: does evaluating `expr` perform a side effect? A method call
/// (output intrinsic, inlined private method) counts; a `.call` names a
/// built-in function and does not, unless (F-0412) its callee names a
/// contract method, which ANF lowering resolves to a method call.
fn exprHasEffect(methods: []const MethodNode, expr: Expression) bool {
    return switch (expr) {
        .increment, .decrement, .method_call => true,
        .call => |ce| blk: {
            if (isContractMethod(methods, ce.callee)) break :blk true;
            for (ce.args) |a| if (exprHasEffect(methods, a)) break :blk true;
            break :blk false;
        },
        .binary_op => |bo| exprHasEffect(methods, bo.left) or exprHasEffect(methods, bo.right),
        .unary_op => |uo| exprHasEffect(methods, uo.operand),
        .ternary => |t| exprHasEffect(methods, t.condition) or exprHasEffect(methods, t.then_expr) or exprHasEffect(methods, t.else_expr),
        .index_access => |ia| exprHasEffect(methods, ia.object) or exprHasEffect(methods, ia.index),
        .array_literal => |elems| blk: {
            for (elems) |e| if (exprHasEffect(methods, e)) break :blk true;
            break :blk false;
        },
        else => false,
    };
}

/// Whether `name` names one of the contract's methods: the test ANF lowering
/// applies to a bare `name(...)` call before emitting a `method_call`. F-0412.
fn isContractMethod(methods: []const MethodNode, name: []const u8) bool {
    for (methods) |m| if (std.mem.eql(u8, m.name, name)) return true;
    return false;
}

/// Syntactic: does evaluating `expr` read a non-literal value?
fn exprHasRead(expr: Expression) bool {
    return switch (expr) {
        .identifier, .property_access => true,
        .call => |ce| blk: {
            for (ce.args) |a| if (exprHasRead(a)) break :blk true;
            break :blk false;
        },
        .method_call => |mc| blk: {
            for (mc.args) |a| if (exprHasRead(a)) break :blk true;
            break :blk false;
        },
        .binary_op => |bo| exprHasRead(bo.left) or exprHasRead(bo.right),
        .unary_op => |uo| exprHasRead(uo.operand),
        .increment => |iv| exprHasRead(iv.operand),
        .decrement => |dv| exprHasRead(dv.operand),
        .ternary => |t| exprHasRead(t.condition) or exprHasRead(t.then_expr) or exprHasRead(t.else_expr),
        .index_access => |ia| exprHasRead(ia.object) or exprHasRead(ia.index),
        .array_literal => |elems| blk: {
            for (elems) |e| if (exprHasRead(e)) break :blk true;
            break :blk false;
        },
        else => false,
    };
}

fn isPureReference(expr: Expression) bool {
    return switch (expr) {
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier, .property_access => true,
        // F-0535: a negated literal of any width is pure. Without the
        // `.literal_bigint` arm, `this.arr[-<oversize>n]++` bound its index to
        // a temporary in `desugarIndexIncrement`, so the oversize-literal range
        // check in `rewriteIndexAssign` never saw a literal and the runtime
        // dispatch was emitted.
        .unary_op => |uo| uo.op == .negate and (uo.operand == .literal_int or uo.operand == .literal_bigint),
        else => false,
    };
}

// ============================================================================
// Tests
// ============================================================================

test "expand no-op when no fixed arrays" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var props = [_]PropertyNode{
        .{ .name = "count", .type_info = .bigint, .readonly = false },
    };
    const ctor = ConstructorNode{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
    const contract = ContractNode{
        .name = "Test",
        .parent_class = .stateful_smart_contract,
        .properties = &props,
        .constructor = ctor,
        .methods = &.{},
    };
    const result = try expand(alloc, contract);
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expectEqual(@as(usize, 1), result.contract.properties.len);
}

test "expand flat FixedArray<bigint, 3>" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var props = [_]PropertyNode{
        .{
            .name = "board",
            .type_info = .fixed_array,
            .readonly = false,
            .fixed_array_length = 3,
            .fixed_array_element = .bigint,
        },
    };
    const ctor = ConstructorNode{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
    const contract = ContractNode{
        .name = "T",
        .parent_class = .stateful_smart_contract,
        .properties = &props,
        .constructor = ctor,
        .methods = &.{},
    };
    const result = try expand(alloc, contract);
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expectEqual(@as(usize, 3), result.contract.properties.len);
    try std.testing.expectEqualStrings("board__0", result.contract.properties[0].name);
    try std.testing.expectEqualStrings("board__1", result.contract.properties[1].name);
    try std.testing.expectEqualStrings("board__2", result.contract.properties[2].name);
    try std.testing.expect(result.contract.properties[0].synthetic_array_chain != null);
    try std.testing.expectEqual(@as(usize, 1), result.contract.properties[0].synthetic_array_chain.?.len);
    try std.testing.expectEqual(@as(u32, 0), result.contract.properties[0].synthetic_array_chain.?[0].index);
    try std.testing.expectEqual(@as(u32, 3), result.contract.properties[0].synthetic_array_chain.?[0].length);
}

test "expand FixedArray<void, N> is rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var props = [_]PropertyNode{
        .{
            .name = "x",
            .type_info = .fixed_array,
            .readonly = false,
            .fixed_array_length = 3,
            .fixed_array_element = .void,
        },
    };
    const ctor = ConstructorNode{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
    const contract = ContractNode{
        .name = "T",
        .parent_class = .stateful_smart_contract,
        .properties = &props,
        .constructor = ctor,
        .methods = &.{},
    };
    const result = try expand(alloc, contract);
    try std.testing.expect(result.errors.len > 0);
}

test "expand literal initializer distributes" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const elems = try alloc.alloc(Expression, 3);
    elems[0] = .{ .literal_int = 10 };
    elems[1] = .{ .literal_int = 20 };
    elems[2] = .{ .literal_int = 30 };

    var props = [_]PropertyNode{
        .{
            .name = "scores",
            .type_info = .fixed_array,
            .readonly = false,
            .initializer = .{ .array_literal = elems },
            .fixed_array_length = 3,
            .fixed_array_element = .bigint,
        },
    };
    const ctor = ConstructorNode{ .params = &.{}, .super_args = &.{}, .assignments = &.{} };
    const contract = ContractNode{
        .name = "T",
        .parent_class = .stateful_smart_contract,
        .properties = &props,
        .constructor = ctor,
        .methods = &.{},
    };
    const result = try expand(alloc, contract);
    try std.testing.expectEqual(@as(usize, 0), result.errors.len);
    try std.testing.expectEqual(@as(usize, 3), result.contract.properties.len);
    try std.testing.expectEqual(@as(i64, 10), result.contract.properties[0].initializer.?.literal_int);
    try std.testing.expectEqual(@as(i64, 20), result.contract.properties[1].initializer.?.literal_int);
    try std.testing.expectEqual(@as(i64, 30), result.contract.properties[2].initializer.?.literal_int);
}
