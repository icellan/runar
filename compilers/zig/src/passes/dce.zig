//! Dead Code Elimination pass for ANF IR.
//!
//! Removes bindings whose results are never referenced by other bindings,
//! preserving bindings with observable side effects (assert, update_prop,
//! check_preimage, add_output, etc.).
//!
//! "Results" is plural on purpose (N-140). A binding does not only define its
//! own `name`: an `if` that merges branch locals also defines every name in
//! `results`, and both an `if` and a `loop` define the names their nested
//! bindings bind. Liveness used to test `used.contains(binding.name)` alone,
//! so an `if` named `t9` carrying `results` `["a","b"]` -- a name nothing ever
//! references, because callers reference `a` and `b` -- was deleted whenever
//! its arms happened to be pure, and the merged locals kept their pre-branch
//! values. See `conformance/dce/live-if.test.ts`.
//!
//! F-108: a private method's last binding is its return value -- stack
//! lowering inlines the helper at each `method_call` and takes that binding as
//! the call's result -- so it is a liveness root even though nothing inside the
//! method references it. See `eliminateDeadBindingsInMethod` and
//! `conformance/dce/private-return.test.ts`.
//!
//! This is the definition of DCE, not a pass the pipeline runs on its own
//! (GK-DOC-007; the header used to claim otherwise, and compiler_api.zig runs
//! no whole-program `eliminateDeadCode`). It has two production callers:
//!
//!   - `ec_optimizer.zig`'s `optimize`, which runs `eliminateDeadBindingsInMethod`
//!     over every method only when an EC rewrite fired in some method (the
//!     N-097 gate, the TS reference's `optimizeEC`), then
//!     `eliminateDeadBindingsAmongInMethod` for orphans inside if arms and
//!     loop bodies. A program no EC rewrite touches is never fully DCE'd.
//!   - `constant_fold.zig`'s `foldConstantsAndPrune` (N-138), which calls
//!     `eliminateDeadBindingsAmongInMethod` to remove only the operand
//!     bindings the fold itself orphaned.
//!
//! Do not move full DCE ahead of the EC gate: in the TS tier that breaks
//! compilation of 11 conformance fixtures (R-194).

const std = @import("std");
const types = @import("../ir/types.zig");
const Allocator = std.mem.Allocator;

// ============================================================================
// Public API
// ============================================================================

/// Eliminate dead bindings across all methods in the program.
/// Returns a new program with unreferenced bindings removed.
/// When no dead code is found, returns the input program unchanged (no allocation).
pub fn eliminateDeadCode(allocator: Allocator, program: types.ANFProgram) !types.ANFProgram {
    var any_changed = false;
    var positional = try positionalMethods(allocator, program);
    defer positional.deinit();
    const new_methods = try allocator.alloc(types.ANFMethod, program.methods.len);
    errdefer allocator.free(new_methods);

    for (program.methods, 0..) |method, i| {
        if (positional.contains(method.name)) { // F-0253
            new_methods[i] = method;
            continue;
        }
        const optimized_body = try eliminateDeadBindingsInMethod(allocator, method);
        const changed = optimized_body.ptr != method.body.ptr;
        if (changed) any_changed = true;
        new_methods[i] = .{
            .name = method.name,
            .is_public = method.is_public,
            .params = method.params,
            .bindings = method.bindings,
            .body = optimized_body,
            .sighash_type = method.sighash_type,
        };
    }

    if (!any_changed) {
        allocator.free(new_methods);
        return program;
    }

    return .{
        .contract_name = program.contract_name,
        .parent_class = program.parent_class,
        .properties = program.properties,
        .constructor = program.constructor,
        .methods = new_methods,
    };
}

// ============================================================================
// Core algorithm
// ============================================================================

/// F-0253: the methods whose stack slots a `raw_script` reads by POSITION.
///
/// An `asm()` span with `in_arity` above 0 pops the top slots of the stack,
/// whatever bindings hold them, and names none of them. Deleting a binding, or
/// moving its last use (folding `d * 3n` to `6n` drops the read of `d`),
/// changes which value the span reads. So the constant folder, the EC optimizer
/// and DCE leave these methods as written.
///
/// Private methods are inlined, so this covers every method that reaches such a
/// span through calls, and every method those call: a helper's leftover slots
/// stay on its caller's stack, below the result.
///
/// The keys point into `program`. The caller must `deinit` the set.
pub fn positionalMethods(allocator: Allocator, program: types.ANFProgram) !std.StringHashMap(void) {
    var positional = std.StringHashMap(void).init(allocator);
    errdefer positional.deinit();
    for (program.methods) |method| {
        if (readsByPosition(method.body)) try positional.put(method.name, {});
    }
    if (positional.count() == 0) return positional;
    // Callers first, to a fixed point, then everything the set calls. A callee
    // added in the second step does not make its other callers positional.
    var grew = true;
    while (grew) {
        grew = false;
        for (program.methods) |method| {
            if (positional.contains(method.name)) continue;
            if (callsOneOf(method.body, &positional)) {
                try positional.put(method.name, {});
                grew = true;
            }
        }
    }
    grew = true;
    while (grew) {
        const before = positional.count();
        for (program.methods) |method| {
            if (positional.contains(method.name)) try addCallees(method.body, &positional);
        }
        grew = positional.count() != before;
    }
    return positional;
}

fn readsByPosition(bindings: []const types.ANFBinding) bool {
    for (bindings) |b| {
        const reads = switch (b.value) {
            .raw_script => |rs| rs.in_arity > 0,
            .@"if" => |v| readsByPosition(v.then) or readsByPosition(v.@"else"),
            .loop => |v| readsByPosition(v.body),
            else => false,
        };
        if (reads) return true;
    }
    return false;
}

fn callsOneOf(bindings: []const types.ANFBinding, names: *const std.StringHashMap(void)) bool {
    for (bindings) |b| {
        const calls = switch (b.value) {
            .method_call => |mc| names.contains(mc.method),
            .@"if" => |v| callsOneOf(v.then, names) or callsOneOf(v.@"else", names),
            .loop => |v| callsOneOf(v.body, names),
            else => false,
        };
        if (calls) return true;
    }
    return false;
}

fn addCallees(bindings: []const types.ANFBinding, out: *std.StringHashMap(void)) !void {
    for (bindings) |b| {
        switch (b.value) {
            .method_call => |mc| try out.put(mc.method, {}),
            .@"if" => |v| {
                try addCallees(v.then, out);
                try addCallees(v.@"else", out);
            },
            .loop => |v| try addCallees(v.body, out),
            else => {},
        }
    }
}

/// F-108: whether `method`'s LAST binding is its return value. Stack lowering
/// inlines a private method at each `method_call` and takes that binding as the
/// call's result, so it is a liveness root even though nothing inside the
/// method references it; without the root a pure return expression
/// (`return n + 1n`) was deleted and the helper emptied. The predicate is the
/// one stack lowering uses to collect inlinable private methods. A public
/// method's last binding is never a return value.
fn returnsLastBinding(method: types.ANFMethod) bool {
    return !method.is_public and !std.mem.eql(u8, method.name, "constructor");
}

/// Dead-binding elimination for a whole method body: `eliminateDeadBindings`
/// plus the F-108 root (a private method's last binding is always live).
/// Caller must free the returned slice. The input body is NOT freed.
pub fn eliminateDeadBindingsInMethod(allocator: Allocator, method: types.ANFMethod) ![]types.ANFBinding {
    return eliminateDeadBindingsImpl(allocator, method.body, returnsLastBinding(method));
}

/// Remove bindings whose results are never referenced.
/// Iterates until stable, handling transitive dead code.
/// Caller must free the returned slice. The input `body` is NOT freed by this function.
/// Roots nothing but side effects: for a method body, use
/// `eliminateDeadBindingsInMethod`, which also roots a private method's return value.
pub fn eliminateDeadBindings(allocator: Allocator, body: []types.ANFBinding) ![]types.ANFBinding {
    return eliminateDeadBindingsImpl(allocator, body, false);
}

/// N-138: `eliminateDeadBindingsInMethod` restricted to bindings whose name is
/// in `candidates`; every other binding is kept as if live. The constant folder
/// uses it to drop the operand bindings its own rewrites orphaned (the `1`
/// under a folded `-1n`) without also deleting bindings that were already dead
/// before folding, so fold-ON output does not move for a program the folder did
/// not change. Caller must free the returned slice; the input body is NOT freed.
pub fn eliminateDeadBindingsAmongInMethod(
    allocator: Allocator,
    method: types.ANFMethod,
    candidates: *const std.StringHashMap(void),
) ![]types.ANFBinding {
    const keep_last = returnsLastBinding(method);
    var body = try eliminateDeadBindingsFiltered(allocator, method.body, keep_last, candidates);
    // N-446: the fold also orphans operands INSIDE `if` arms and loop bodies
    // (`-5n` in an else arm). Filtering only the top level left them there,
    // stack lowering pushed them, and the arms ended at different depths.
    // Prune the nested scopes too, then re-filter the top level, to a fixed
    // point (a nested removal can orphan a top-level operand).
    while (try pruneNestedOrphans(allocator, &body, candidates)) {
        const next = try eliminateDeadBindingsFiltered(allocator, body, keep_last, candidates);
        allocator.free(body);
        body = next;
    }
    return body;
}

/// N-446: remove fold-orphaned pure bindings from every nested scope (`if`
/// arms, `loop` bodies, recursively); returns whether anything was removed.
///
/// A nested binding is removed only if it is a candidate (referenced before
/// folding), is referenced by NO binding anywhere in the method now (arm
/// bindings can be read after the `if` by name, so an arm is never filtered
/// against its own references alone), is not one of its `if`'s declared
/// `results` (stack lowering requires those slots in both arms), is
/// side-effect free, and is not itself an `if` / `loop` (those are recursed
/// into instead). Only the candidate-restricted fold prune calls this; the
/// EC-gated DCE stays top-level, so fold-OFF output cannot move. A changed
/// `if` / `loop` node is re-allocated, never edited in place (its pointer may
/// be shared with the pre-fold program). Replaced slices are not freed, for
/// the same reason.
fn pruneNestedOrphans(
    allocator: Allocator,
    body: *[]types.ANFBinding,
    candidates: *const std.StringHashMap(void),
) !bool {
    var any = false;
    while (true) {
        var refs = std.StringHashMap(void).init(allocator);
        defer refs.deinit();
        for (body.*) |b| try collectRefs(b.value, &refs);
        if (!try pruneScope(allocator, body, false, &.{}, &refs, candidates)) return any;
        any = true;
    }
}

fn pruneScope(
    allocator: Allocator,
    scope: *[]types.ANFBinding,
    nested: bool,
    protect: []const []const u8,
    refs: *const std.StringHashMap(void),
    candidates: *const std.StringHashMap(void),
) !bool {
    var changed = false;
    var out = std.ArrayListUnmanaged(types.ANFBinding).empty;
    errdefer out.deinit(allocator);
    for (scope.*) |b| {
        switch (b.value) {
            .@"if" => |if_val| {
                var then_b = if_val.then;
                var else_b = if_val.@"else";
                const t = try pruneScope(allocator, &then_b, true, if_val.results, refs, candidates);
                const e = try pruneScope(allocator, &else_b, true, if_val.results, refs, candidates);
                if (t or e) {
                    const nv = try allocator.create(types.ANFIf);
                    nv.* = if_val.*;
                    nv.then = then_b;
                    nv.@"else" = else_b;
                    var nb = b;
                    nb.value = .{ .@"if" = nv };
                    try out.append(allocator, nb);
                    changed = true;
                } else try out.append(allocator, b);
            },
            .loop => |loop_val| {
                var body_b = loop_val.body;
                if (try pruneScope(allocator, &body_b, true, &.{}, refs, candidates)) {
                    const nv = try allocator.create(types.ANFLoop);
                    nv.* = loop_val.*;
                    nv.body = body_b;
                    var nb = b;
                    nb.value = .{ .loop = nv };
                    try out.append(allocator, nb);
                    changed = true;
                } else try out.append(allocator, b);
            },
            else => {
                var is_result = false;
                for (protect) |r| {
                    if (std.mem.eql(u8, r, b.name)) is_result = true;
                }
                if (nested and candidates.contains(b.name) and !refs.contains(b.name) and
                    !is_result and !hasSideEffect(b.value))
                {
                    changed = true;
                } else try out.append(allocator, b);
            },
        }
    }
    if (!changed) {
        out.deinit(allocator);
        return false;
    }
    scope.* = try out.toOwnedSlice(allocator);
    return true;
}

fn eliminateDeadBindingsImpl(allocator: Allocator, body: []types.ANFBinding, keep_last: bool) ![]types.ANFBinding {
    return eliminateDeadBindingsFiltered(allocator, body, keep_last, null);
}

fn eliminateDeadBindingsFiltered(
    allocator: Allocator,
    body: []types.ANFBinding,
    keep_last: bool,
    candidates: ?*const std.StringHashMap(void),
) ![]types.ANFBinding {
    var current = body;
    var owns_current = false;
    var changed = true;

    while (changed) {
        changed = false;

        // Per-binding ref sets, plus how many DISTINCT bindings reference each
        // name. Subtracting a binding's own contribution below is what keeps
        // the liveness rule from degenerating into "never delete an `if` or a
        // `loop`" -- an arm's bindings almost always reference each other.
        const own_refs = try allocator.alloc(std.StringHashMap(void), current.len);
        // Every map is initialised (an empty StringHashMap allocates nothing and
        // cannot fail) BEFORE the cleanup below is registered and before any
        // fallible reference collection. The cleanup visits the whole array, so
        // an error partway through the collection loop used to deinitialise
        // slots that were still `undefined` (F-0730).
        for (own_refs) |*m| m.* = std.StringHashMap(void).init(allocator);
        defer {
            for (own_refs) |*m| m.deinit();
            allocator.free(own_refs);
        }
        var ref_count = std.StringHashMap(usize).init(allocator);
        defer ref_count.deinit();

        for (current, 0..) |binding, i| {
            try collectRefs(binding.value, &own_refs[i]);
            var it = own_refs[i].keyIterator();
            while (it.next()) |name| {
                const gop = try ref_count.getOrPut(name.*);
                if (!gop.found_existing) gop.value_ptr.* = 0;
                gop.value_ptr.* += 1;
            }
        }

        var filtered = std.ArrayListUnmanaged(types.ANFBinding).empty;
        defer filtered.deinit(allocator);

        for (current, 0..) |binding, i| {
            const live = try isReferencedExternally(allocator, binding, &own_refs[i], &ref_count);
            const root = keep_last and i == current.len - 1;
            const protected = if (candidates) |c| !c.contains(binding.name) else false;
            if (root or protected or live or hasSideEffect(binding.value)) {
                try filtered.append(allocator, binding);
            } else {
                changed = true;
            }
        }

        const new_slice = try filtered.toOwnedSlice(allocator);
        if (owns_current) allocator.free(current);
        current = new_slice;
        owns_current = true;
    }

    return current;
}

/// Every SSA name a binding brings into scope: its own `name`, plus -- for the
/// two nesting kinds -- an `if`'s declared `results` (the merged branch locals
/// / property slots both arms leave behind) and the names bound inside `then`,
/// `else` and a `loop` body, recursively.
///
/// `iter_var` is deliberately absent: it is the loop's own induction variable,
/// referenced only from inside the body, so counting it as defined would make
/// every non-trivial loop unconditionally live.
fn collectDefinedNames(binding: types.ANFBinding, out: *std.StringHashMap(void)) !void {
    try out.put(binding.name, {});
    switch (binding.value) {
        .@"if" => |if_val| {
            for (if_val.results) |r| try out.put(r, {});
            for (if_val.then) |b| try collectDefinedNames(b, out);
            for (if_val.@"else") |b| try collectDefinedNames(b, out);
        },
        .loop => |loop_val| {
            for (loop_val.body) |b| try collectDefinedNames(b, out);
        },
        else => {},
    }
}

/// Is any name this binding defines referenced by some OTHER binding?
///
/// For a non-nesting binding this is exactly the old
/// `used.contains(binding.name)`: ANF has no self-reference, so `own_refs`
/// never holds the binding's own name and the subtraction is a no-op.
fn isReferencedExternally(
    allocator: Allocator,
    binding: types.ANFBinding,
    own_refs: *const std.StringHashMap(void),
    ref_count: *const std.StringHashMap(usize),
) !bool {
    var defined = std.StringHashMap(void).init(allocator);
    defer defined.deinit();
    try collectDefinedNames(binding, &defined);

    var it = defined.keyIterator();
    while (it.next()) |name| {
        const total = ref_count.get(name.*) orelse 0;
        const own: usize = if (own_refs.contains(name.*)) 1 else 0;
        if (total > own) return true;
    }
    return false;
}

/// Walk an ANFValue and collect all binding name references.
pub fn collectRefs(v: types.ANFValue, used: *std.StringHashMap(void)) !void {
    switch (v) {
        // N-356: a reassigned parameter is bound under its own name and read
        // back as `load_param <name>`; count the read so DCE keeps the
        // rebinding. Matches TS collectRefsFromValue.
        .load_param => |lp| try used.put(lp.name, {}),
        .load_const => |lc| {
            switch (lc.value) {
                .string => |s| {
                    if (std.mem.startsWith(u8, s, "@ref:"))
                        try used.put(s[5..], {});
                },
                else => {},
            }
            return;
        },
        .load_prop, .get_state_script => return,
        .bin_op => |bo| {
            try used.put(bo.left, {});
            try used.put(bo.right, {});
        },
        .unary_op => |uo| try used.put(uo.operand, {}),
        .call => |c| {
            for (c.args) |arg| try used.put(arg, {});
        },
        .method_call => |mc| {
            try used.put(mc.object, {});
            for (mc.args) |arg| try used.put(arg, {});
        },
        .@"if" => |if_val| {
            try used.put(if_val.cond, {});
            for (if_val.then) |b| try collectRefs(b.value, used);
            for (if_val.@"else") |b| try collectRefs(b.value, used);
        },
        .loop => |loop_val| {
            for (loop_val.body) |b| try collectRefs(b.value, used);
        },
        .assert => |a| try used.put(a.value, {}),
        .update_prop => |up| try used.put(up.value, {}),
        .check_preimage => |cp| try used.put(cp.preimage, {}),
        .deserialize_state => |ds| try used.put(ds.preimage, {}),
        .add_output => |ao| {
            try used.put(ao.satoshis, {});
            for (ao.state_values) |sv| try used.put(sv, {});
            if (ao.preimage.len > 0) try used.put(ao.preimage, {});
        },
        .add_raw_output => |aro| {
            try used.put(aro.satoshis, {});
            if (aro.script_bytes.len > 0) try used.put(aro.script_bytes, {});
        },
        .add_data_output => |ado| {
            try used.put(ado.satoshis, {});
            if (ado.script_bytes.len > 0) try used.put(ado.script_bytes, {});
        },
        .array_literal => |al| {
            for (al.elements) |e| try used.put(e, {});
        },
        .raw_script => {
            // Opaque byte span — no SSA operand refs. Stack effect is declared
            // via in_arity / out_arity and consumed by the stack lowerer.
        },
    }
}

/// Return true if this value kind has observable side effects.
/// F-003: every ANFValue variant is enumerated explicitly (no `else`) so
/// adding a new variant fails at Zig compile time here instead of silently
/// defaulting to "pure" — which would let DCE delete an effectful binding.
/// bin_op operators whose opcode can fail at runtime (see `hasSideEffect`).
fn isPartialBinOp(op: []const u8) bool {
    const partial = [_][]const u8{ "/", "%", "&", "|", "^", "<<", ">>" };
    for (partial) |p| {
        if (std.mem.eql(u8, op, p)) return true;
    }
    return false;
}

pub fn hasSideEffect(v: types.ANFValue) bool {
    return switch (v) {
        .assert, .update_prop, .check_preimage, .deserialize_state,
        .add_output, .add_raw_output, .add_data_output, .call, .method_call,
        // raw_script bytes are opaque — DCE must never eliminate them, even
        // when the binding is unreferenced.
        .raw_script,
        => true,
        // R-140: `if` / `loop` are effectful IFF some NESTED binding is.
        //
        // They used to sit in the unconditional list above, so an unreferenced
        // branch or loop whose bodies are entirely pure was kept here and
        // deleted by the Go, Java, Rust and TypeScript tiers — three tiers
        // against four on the same predicate. Measured on the predicate
        // itself, since no shipped path reaches DCE with that shape today and
        // the conformance suite therefore cannot see it:
        //
        //     go  HasSideEffect(pure if)   = false   zig (before) = true
        //     go  HasSideEffect(pure loop) = false   zig (before) = true
        //
        // Recursion is what makes retention both safe and precise: nested
        // bindings live inside the parent node rather than flattened into the
        // method body, so dropping an effectful `if` would take every nested
        // assert / check_preimage / add_output with it — retention is
        // all-or-nothing. Mirrors packages/runar-compiler/src/optimizer/dce.ts
        // and compilers/go/frontend/dce.go.
        .@"if" => |iv| blk: {
            for (iv.then) |b| {
                if (hasSideEffect(b.value)) break :blk true;
            }
            for (iv.@"else") |b| {
                if (hasSideEffect(b.value)) break :blk true;
            }
            break :blk false;
        },
        .loop => |lv| blk: {
            for (lv.body) |b| {
                if (hasSideEffect(b.value)) break :blk true;
            }
            break :blk false;
        },
        // Issue #109 (@embedAlways): a load_prop injected to force a readonly
        // field into the deployed locking script carries `preserve = true`, so
        // DCE must keep it even though nothing references it. Ordinary
        // load_props (preserve = false) remain freely eliminable.
        .load_prop => |lp| lp.preserve,
        // A bin_op that can ABORT the script is not removable: purity is not
        // totality (spec/semantics.md §3.7). `& | ^` fail on operands of
        // unequal byte length, `<< >>` on a negative count, `/ %` on a zero
        // divisor; deleting the binding turns an abort into an accept
        // (execution-fuzzer seed 1351961626). Mirrors
        // packages/runar-compiler/src/optimizer/dce.ts.
        .bin_op => |bo| isPartialBinOp(bo.op),
        .load_param,
        .load_const,
        .unary_op,
        .get_state_script,
        .array_literal,
        => false,
    };
}

// ============================================================================
// Tests
// ============================================================================

test "eliminateDeadBindings removes unreferenced pure bindings" {
    const alloc = std.testing.allocator;

    var body_arr = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .string = "dead" } } }, .source_loc = null },
        .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .integer = 42 } } }, .source_loc = null },
        .{ .name = "t2", .value = .{ .assert = .{ .value = "t1" } }, .source_loc = null },
    };

    const result = try eliminateDeadBindings(alloc, &body_arr);
    defer alloc.free(result);

    // t0 is dead (not referenced), t1 is kept (referenced by t2), t2 is kept (side effect)
    try std.testing.expectEqual(@as(usize, 2), result.len);
    try std.testing.expectEqualStrings("t1", result[0].name);
    try std.testing.expectEqualStrings("t2", result[1].name);
}

test "eliminateDeadBindings handles transitive dead code" {
    const alloc = std.testing.allocator;

    var body_arr = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .string = "dead_base" } } }, .source_loc = null },
        .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .string = "@ref:t0" } } }, .source_loc = null },
        .{ .name = "t2", .value = .{ .load_const = .{ .value = .{ .integer = 1 } } }, .source_loc = null },
        .{ .name = "t3", .value = .{ .assert = .{ .value = "t2" } }, .source_loc = null },
    };

    const result = try eliminateDeadBindings(alloc, &body_arr);
    defer alloc.free(result);

    // t0 referenced by t1, but t1 itself is dead → both eliminated transitively
    try std.testing.expectEqual(@as(usize, 2), result.len);
    try std.testing.expectEqualStrings("t2", result[0].name);
    try std.testing.expectEqualStrings("t3", result[1].name);
}

test "eliminateDeadBindings preserves side-effecting bindings" {
    const alloc = std.testing.allocator;

    var body_arr = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 5 } } }, .source_loc = null },
        .{ .name = "t1", .value = .{ .update_prop = .{ .name = "count", .value = "t0" } }, .source_loc = null },
    };

    const result = try eliminateDeadBindings(alloc, &body_arr);
    defer alloc.free(result);

    // Both kept: t0 is referenced by t1, t1 has side effect
    try std.testing.expectEqual(@as(usize, 2), result.len);
}

// R-140: the predicate itself, pinned. No shipped path reaches DCE with an
// unreferenced pure branch today, so an end-to-end hex test cannot see this
// divergence — the predicate is the only place it is observable, and it is
// where the three tiers disagreed with the other four.
test "R-140 hasSideEffect recurses into if / loop bodies" {
    var then_b = [_]types.ANFBinding{.{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .integer = 1 } } }, .source_loc = null }};
    var else_b = [_]types.ANFBinding{.{ .name = "t2", .value = .{ .load_const = .{ .value = .{ .integer = 2 } } }, .source_loc = null }};
    var pure_if = types.ANFIf{ .cond = "c", .then = then_b[0..], .@"else" = else_b[0..] };
    try std.testing.expect(!hasSideEffect(.{ .@"if" = &pure_if }));

    var body_b = [_]types.ANFBinding{.{ .name = "t3", .value = .{ .load_const = .{ .value = .{ .integer = 3 } } }, .source_loc = null }};
    var pure_loop = types.ANFLoop{ .count = 2, .body = body_b[0..], .iter_var = "i" };
    try std.testing.expect(!hasSideEffect(.{ .loop = &pure_loop }));

    // An effect in EITHER arm keeps the node.
    var eff_b = [_]types.ANFBinding{.{ .name = "t4", .value = .{ .assert = .{ .value = "c" } }, .source_loc = null }};
    var eff_then = types.ANFIf{ .cond = "c", .then = eff_b[0..], .@"else" = else_b[0..] };
    try std.testing.expect(hasSideEffect(.{ .@"if" = &eff_then }));
    var eff_else = types.ANFIf{ .cond = "c", .then = then_b[0..], .@"else" = eff_b[0..] };
    try std.testing.expect(hasSideEffect(.{ .@"if" = &eff_else }));

    var eff_loop = types.ANFLoop{ .count = 2, .body = eff_b[0..], .iter_var = "i" };
    try std.testing.expect(hasSideEffect(.{ .loop = &eff_loop }));

    // And an effect two levels down — the case a top-level-only scan misses.
    var inner_holder = [_]types.ANFBinding{.{ .name = "t5", .value = .{ .@"if" = &eff_then }, .source_loc = null }};
    var outer = types.ANFIf{ .cond = "c", .then = inner_holder[0..], .@"else" = else_b[0..] };
    try std.testing.expect(hasSideEffect(.{ .@"if" = &outer }));

    // An empty `if` carries nothing, so it carries no effect.
    var empty = types.ANFIf{ .cond = "c", .then = &.{}, .@"else" = &.{} };
    try std.testing.expect(!hasSideEffect(.{ .@"if" = &empty }));
}

// F-108: a private method's last binding is its return value and must survive
// DCE (with its inputs); a genuinely dead binding ahead of it is still dropped,
// and a PUBLIC method's unreferenced pure last binding is still eliminated.
// Does not prove spendability -- conformance/dce/private-return.test.ts runs the
// compiled script on all seven tiers.
test "F-108 eliminateDeadBindingsInMethod roots a private method's return value" {
    const alloc = std.testing.allocator;

    var body_arr = [_]types.ANFBinding{
        .{ .name = "dead", .value = .{ .load_const = .{ .value = .{ .integer = 7 } } }, .source_loc = null },
        .{ .name = "t0", .value = .{ .load_param = .{ .name = "n" } }, .source_loc = null },
        .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .integer = 1 } } }, .source_loc = null },
        .{ .name = "t2", .value = .{ .bin_op = .{ .op = "+", .left = "t0", .right = "t1" } }, .source_loc = null },
    };

    const private_result = try eliminateDeadBindingsInMethod(alloc, .{ .name = "add1", .is_public = false, .body = &body_arr });
    defer alloc.free(private_result);
    try std.testing.expectEqual(@as(usize, 3), private_result.len);
    try std.testing.expectEqualStrings("t0", private_result[0].name);
    try std.testing.expectEqualStrings("t1", private_result[1].name);
    try std.testing.expectEqualStrings("t2", private_result[2].name);

    const public_result = try eliminateDeadBindingsInMethod(alloc, .{ .name = "pub_m", .is_public = true, .body = &body_arr });
    defer alloc.free(public_result);
    try std.testing.expectEqual(@as(usize, 0), public_result.len);
}
