//! Pass 5: Stack Lower — transforms ANF IR into Stack IR (Bitcoin Script stack operations).
//!
//! This is the core of the compiler. The algorithm maps named variables to stack positions
//! and emits PICK/ROLL/DUP/SWAP/ROT/OVER operations to shuttle values into the correct
//! positions for each operation.
//!
//! The central data structure is StackMap, which tracks which named variable lives at which
//! stack depth (0 = top of stack). bringToTop is the critical function that emits the
//! minimal sequence of opcodes to move a variable to the top.

const std = @import("std");
const types = @import("../ir/types.zig");
const required_fields = @import("../ir/required_fields.zig");
const opcodes = @import("../codegen/opcodes.zig");
const stateful_templates = @import("helpers/stateful_templates.zig");
const crypto_builtins = @import("helpers/crypto_builtins.zig");
const crypto_emitters = @import("helpers/crypto_emitters.zig");
const blake3_emitters = @import("helpers/blake3_emitters.zig");
const ec_emitters = @import("helpers/ec_emitters.zig");
const nist_ec_emitters = @import("helpers/nist_ec_emitters.zig");
const pq_emitters = @import("helpers/pq_emitters.zig");
const sha256_emitters = @import("helpers/sha256_emitters.zig");
const babybear_emitters = @import("helpers/babybear_emitters.zig");
const koalabear_emitters = @import("helpers/koalabear_emitters.zig");
const bn254_emitters = @import("helpers/bn254_emitters.zig");
const poseidon2_merkle = @import("helpers/poseidon2_merkle.zig");
const merkle_emitters = @import("helpers/merkle_emitters.zig");
// N-100: the branch arms are peepholed HERE, while each arm is still a separate
// instruction stream, because whether an `else` CLAUSE exists at all is decided
// from the arm's post-optimization body. See `lowerIfExprImpl`.
const peephole = @import("peephole.zig");
const Allocator = std.mem.Allocator;
const Opcode = types.Opcode;

/// The largest exponent `pow(base, exp)` computes, and therefore the largest
/// one the emitted script ACCEPTS — `lowerPow` unrolls exactly this many
/// conditional multiplies and refuses anything outside
/// `0 <= exp <= pow_exponent_limit`. The same number lives in
/// `passes/constant_fold.zig` (which must decline to fold outside it); they
/// have to move together or `pow` means different things folded and executed
/// (R-169).
const pow_exponent_limit: u32 = 32;

/// N-343: instructions copied while a branch arm is optimized and spliced
/// into its enclosing stream, summed over every conditional lowered. A work counter for tests
/// (src/tests/n343_composite_nesting_work.zig); nothing in the compiler reads it.
pub var spliced_insts: usize = 0;

// ============================================================================
// StackMap — tracks named variables at stack positions
// ============================================================================

/// StackMap tracks which named variable lives at which stack depth.
/// Depth 0 = top of stack = last element in the slots array.
/// A parallel hash map provides O(1) name-to-depth lookup.
pub const StackMap = struct {
    /// Stack slots: bottom of stack is index 0, top of stack is last element.
    slots: std.ArrayListUnmanaged(?[]const u8) = .empty,
    /// Maps variable names to their array index in slots for O(1) findDepth.
    name_index: std.StringHashMapUnmanaged(usize) = .empty,

    /// Push a value onto the top of the stack (appends to end — O(1) amortized).
    pub fn push(self: *StackMap, allocator: Allocator, name: ?[]const u8) !void {
        const idx = self.slots.items.len;
        try self.slots.append(allocator, name);
        if (name) |n| {
            try self.name_index.put(allocator, n, idx);
        }
    }

    /// Pop the top of the stack (removes from end — O(1)).
    pub fn pop(self: *StackMap) ?[]const u8 {
        if (self.slots.items.len == 0) return null;
        const val = self.slots.items[self.slots.items.len - 1];
        if (val) |v| {
            _ = self.name_index.remove(v);
        }
        self.slots.items.len -= 1;
        return val;
    }

    /// How many slots carry the given name (F-0165).
    pub fn count(self: *const StackMap, name: []const u8) usize {
        var n: usize = 0;
        for (self.slots.items) |slot_opt| {
            const slot = slot_opt orelse continue;
            if (std.mem.eql(u8, slot, name)) n += 1;
        }
        return n;
    }

    /// Find the stack depth (0 = top) of a named variable — O(1) via hash map.
    pub fn findDepth(self: *const StackMap, name: []const u8) ?usize {
        var i = self.slots.items.len;
        while (i > 0) {
            i -= 1;
            const slot = self.slots.items[i] orelse continue;
            if (std.mem.eql(u8, slot, name)) {
                return self.slots.items.len - 1 - i;
            }
        }
        return null;
    }

    fn rebuildNameIndex(self: *StackMap, allocator: Allocator) !void {
        self.name_index.clearRetainingCapacity();
        for (self.slots.items, 0..) |slot, idx| {
            if (slot) |name| {
                try self.name_index.put(allocator, name, idx);
            }
        }
    }

    /// Remove the slot at the given depth (0 = top). Depth d maps to array
    /// index `len - 1 - d`.
    pub fn removeAtDepth(self: *StackMap, allocator: Allocator, d: usize) !void {
        const idx = self.slots.items.len - 1 - d;
        _ = self.slots.orderedRemove(idx);
        try self.rebuildNameIndex(allocator);
    }

    /// Rename the variable at the given depth.
    pub fn renameAtDepth(self: *StackMap, allocator: Allocator, d: usize, new_name: ?[]const u8) !void {
        const idx = self.slots.items.len - 1 - d;
        self.slots.items[idx] = new_name;
        try self.rebuildNameIndex(allocator);
    }

    /// Peek at the variable name at the given depth (0 = top).
    pub fn peekAtDepth(self: *const StackMap, d: usize) ?[]const u8 {
        if (d >= self.slots.items.len) return null;
        return self.slots.items[self.slots.items.len - 1 - d];
    }

    pub fn clone(self: *const StackMap, allocator: Allocator) !StackMap {
        var new_slots: std.ArrayListUnmanaged(?[]const u8) = .empty;
        try new_slots.appendSlice(allocator, self.slots.items);
        var new_index: std.StringHashMapUnmanaged(usize) = .empty;
        try new_index.ensureTotalCapacity(allocator, @intCast(self.slots.items.len));
        for (self.slots.items, 0..) |slot, idx| {
            if (slot) |name| {
                try new_index.put(allocator, name, idx);
            }
        }
        return .{ .slots = new_slots, .name_index = new_index };
    }

    pub fn depth(self: *const StackMap) usize {
        return self.slots.items.len;
    }

    pub fn namedSlots(self: *const StackMap, allocator: Allocator) !std.StringHashMapUnmanaged(void) {
        var set: std.StringHashMapUnmanaged(void) = .empty;
        for (self.slots.items) |slot| {
            if (slot) |s| {
                try set.put(allocator, s, {});
            }
        }
        return set;
    }

    /// How many slots carry each name. The model resolves a name to its
    /// SHALLOWEST slot, so a name held more than once has one live slot and the
    /// rest are dead residue — but they are all still "the name" to a
    /// set-membership test, which is what NEW-018 turned on. See `lowerIf`.
    pub fn nameCounts(self: *const StackMap, allocator: Allocator) !std.StringHashMapUnmanaged(usize) {
        var counts: std.StringHashMapUnmanaged(usize) = .empty;
        for (self.slots.items) |slot| {
            if (slot) |s| {
                const gop = try counts.getOrPut(allocator, s);
                if (!gop.found_existing) gop.value_ptr.* = 0;
                gop.value_ptr.* += 1;
            }
        }
        return counts;
    }

    /// The depths to drop for a MULTISET of names, deepest-first. Takes the
    /// SHALLOWEST occurrences of a name listed more than once — the shallowest
    /// slot is the live one, and it is the one the sibling arm consumed.
    /// Deepest-first so removing a deeper slot does not shift a shallower one.
    /// For a name listed once this is exactly `findDepth`, which also resolves
    /// to the shallowest slot.
    pub fn dropDepthsFor(
        self: *const StackMap,
        allocator: Allocator,
        names: []const []const u8,
    ) !std.ArrayListUnmanaged(usize) {
        var need: std.StringHashMapUnmanaged(usize) = .empty;
        defer need.deinit(allocator);
        for (names) |n| {
            const gop = try need.getOrPut(allocator, n);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += 1;
        }
        var depths: std.ArrayListUnmanaged(usize) = .empty;
        var d: usize = 0;
        while (d < self.depth()) : (d += 1) {
            const slot = self.peekAtDepth(d) orelse continue;
            if (need.getPtr(slot)) |want| {
                if (want.* > 0) {
                    try depths.append(allocator, d);
                    want.* -= 1;
                }
            }
        }
        std.mem.sort(usize, depths.items, {}, comptime std.sort.desc(usize));
        return depths;
    }

    /// Debug string of the slot names (bottom -> top) for error messages.
    /// Mirrors the TS reference compiler's `StackMap.debugSlots`.
    pub fn debugSlots(self: *const StackMap, allocator: Allocator) ![]u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(allocator);
        for (self.slots.items, 0..) |slot, i| {
            if (i > 0) try buf.appendSlice(allocator, ", ");
            try buf.appendSlice(allocator, slot orelse "<null>");
        }
        return buf.toOwnedSlice(allocator);
    }

    pub fn deinit(self: *StackMap, allocator: Allocator) void {
        self.slots.deinit(allocator);
        self.name_index.deinit(allocator);
    }
};

// ============================================================================
// Lowering context
// ============================================================================

const LowerError = error{
    OutOfMemory,
    /// The ANF carries a `__merge$` block in a branch arm but the `if` node
    /// declares no results — the pre-multi-result wire format. `--ir` /
    /// `--ir-parity` are documented surfaces and ANF has no version field, so a
    /// stored ANF from before the node landed deserialises cleanly and the
    /// result count silently falls back to counting the arm's untrimmed block
    /// residue. Refused rather than miscompiled.
    StaleMergedLocalAnf,
    /// The `if` node declares the same result name twice. Result slots are
    /// matched by name, so duplicates cannot be told apart and one value would
    /// silently replace the other while the layout assertion passes by
    /// coincidence.
    DuplicateDeclaredResults,
    VariableNotFound,
    InvalidBuiltin,
    /// R-238: a Merkle builtin's compile-time `depth` argument is outside the
    /// range the emitter unrolls. It used to share `InvalidBuiltin` with "this
    /// builtin does not exist here", so an author who wrote a legal
    /// `merkleRootSha256` with depth 65 was told the BUILTIN was invalid — and
    /// went looking for a misspelled name or a missing port, which is the one
    /// thing that was not wrong. Five peer tiers name the depth and the range.
    MerkleDepthOutOfRange,
    UnsupportedOperation,
    BranchStackMismatch,
    /// A ref (method param or @ref: value) is no longer on the stack at a
    /// point that needs it — a compiler invariant violation historically
    /// caused by unrolled loops consuming outer-scope refs (see lowerForLoop).
    /// Emitting a silent OP_0 here produced scripts that compiled, passed the
    /// env-based interpreter, and then failed on chain — so we fail loudly.
    SilentOpZeroRefused,
    /// #119 tail (H1): a `load_prop` for a property that is neither on the
    /// stack, initialized, nor a constructor parameter has no deploy-time slot
    /// of its own. Coercing it onto slot 0 silently splices an UNRELATED
    /// constructor argument's placeholder into the locking script, so we fail
    /// loudly instead.
    LoadPropNoConstructorSlot,
    /// Layer C: after `lowerIf` returns, the parent stackMap must describe the
    /// physical stack exactly. When it names FEWER slots than the arms left,
    /// every later operand resolves to the wrong slot — the signature of the
    /// whole 2026-08 branch/loop miscompile family. Silent until the UTXO is
    /// already locked, so we fail loudly at compile time instead.
    BranchResultDepthMismatch,
    /// Layer D (#178): the two arms of a conditional end at the same depth but
    /// hold different parent names at the same slot, so every later read of
    /// either slot takes the wrong value on one path. Also raised when the arms
    /// inherit different parent slots, or the parent's post-ENDIF model is not
    /// the inherited order the arms were rolled into.
    BranchLayoutMismatch,
    /// X-0032: a conditional's arm reassigns a local only inside a nested
    /// conditional, so the local is not among the conditional's declared
    /// results and the result trim would drop its new value while an earlier
    /// copy stays deeper: every later read would take that earlier copy.
    ConditionalReassignsLocalOnlyInNestedConditional,
    /// F-0032: one arm of a conditional gives up a slot of a name that is read
    /// after the conditional. Matching the sibling arm would drop its live
    /// value and leave an earlier copy for that read.
    ConditionalArmGivesUpLiveSlot,
    /// N-111: a `method_call` passing MORE arguments than the callee declares.
    /// Surplus args were skipped by the binding loop, which is not the same as
    /// ignoring them: an unbound ref is never consumed, so it stays live on the
    /// stack and shifts every later depth. Measured on the `multi-method`
    /// golden, one surplus arg rewrote the locking script from
    /// 76009c637552958b5aa06900ac67519d00ac68 to
    /// 76009c637552787c958b5aa0697c00ac7767519d00ac68, silently, in all seven
    /// tiers at once. Zig's lowerer is an error-enum channel, so the name is
    /// the diagnostic.
    MethodCallArityMismatch,
    /// N-055: a `method_call` from an `--ir` program reaches a private method
    /// holding an output intrinsic. The source frontend inlines such helpers
    /// before ANF, so the intrinsic always sits in the public method; `--ir`
    /// has no delegation support. `main.zig` prints `ir_output_delegation_error`
    /// for this error: the one sentence all seven tiers share.
    IROutputDelegation,
    /// R-054: `checkMultiSig` with a degenerate threshold. An empty signature
    /// array lowers to a 0-of-N check, which OP_CHECKMULTISIG accepts
    /// unconditionally — an anyone-can-spend output produced from source that
    /// reads like an authorization check. More signatures than public keys is
    /// the opposite sign: an output no witness can ever satisfy. Both are
    /// refused at compile time rather than defended against with extra
    /// opcodes, which would move bytes for every existing valid contract.
    DegenerateMultiSigThreshold,
    /// F-0173: a `method_call` whose method is not a private method. It used
    /// to fall through to the builtin of that name, skipping every IR rule
    /// keyed on kind `call`. The sentence is in `methodCallTargetDiag()`.
    MethodCallTarget,
    /// A method uses the array a private method returned. The sentence is in
    /// `returnedArrayDiag()`.
    ReturnedArrayUsed,
    /// F-0815: a method's maximum stack depth exceeds MAX_STACK_DEPTH
    /// (spec/stack-ir.md: the compiler MUST verify it never exceeds 800). The
    /// sentence is in `stackDepthDiag()`.
    MaxStackDepthExceeded,
    /// F-0529: a public method whose body does not end with an assert (or an
    /// `if` whose arms both do, or a terminal raw_script with out_arity 1).
    /// The spend would be decided by whatever the body leaves on the stack.
    PublicMethodMissingTerminalAssert,
};

// ============================================================================
// N-264: iterative lowering
// ============================================================================

/// A suspended step of the lowering. `lowerBindings`, `lowerIfExpr`,
/// `lowerForLoop` and `inlineMethodCall` are tasks: each place one used to
/// CALL another (an if's two arms, a loop body, an inlined private method's
/// body) now RETURNS the child task instead, and `runLowerTasks` keeps the
/// suspended parents on an explicit heap stack.
///
/// Why: private methods are inlined at every call site, so F-213's per-method
/// nesting bound (128) and N-180's call-depth bound (128) compose
/// multiplicatively — a chain of D helpers that each call the next under K
/// nested ifs is D*K nested ifs here, and the recursive lowering segfaulted at
/// D=16 x 120 (user decision R106: lower iteratively). Every statement runs in
/// the same order, against the same state, as in the recursive version, so
/// the emitted instructions are unchanged. Each task's `destroy` does what
/// the recursive version's `defer`s did, and runs both when the task finishes
/// and, innermost first, when an error unwinds the stack.
const LowerTask = union(enum) {
    bindings: *BindingsTask,
    if_expr: *IfTask,
    inline_call: *InlineTask,
    loop: *LoopTask,

    /// Run until finished (null) or until a nested body must be lowered first
    /// (the child task; the task is stepped again once the child is done).
    fn step(task: LowerTask) LowerError!?LowerTask {
        return switch (task) {
            inline else => |t| t.step(),
        };
    }

    fn destroy(task: LowerTask) void {
        switch (task) {
            inline else => |t| t.destroy(),
        }
    }
};

/// Run `root` and every child it returns, depth-first, on an explicit stack.
fn runLowerTasks(allocator: Allocator, root: LowerTask) LowerError!void {
    var stack: std.ArrayListUnmanaged(LowerTask) = .empty;
    defer stack.deinit(allocator);
    errdefer while (stack.pop()) |task| task.destroy();
    stack.append(allocator, root) catch |err| {
        root.destroy();
        return err;
    };
    while (stack.items.len > 0) {
        const top = stack.items[stack.items.len - 1];
        if (try top.step()) |child| {
            stack.append(allocator, child) catch |err| {
                child.destroy();
                return err;
            };
        } else {
            _ = stack.pop();
            top.destroy();
        }
    }
}

/// `lowerBindings` as a resumable task (N-264). The setup in `start` is the
/// old `lowerBindingsWithArrays` prologue; `destroy` is its
/// `defer self.scope_bindings = saved_scope_bindings`.
const BindingsTask = struct {
    ctx: *LowerCtx,
    bindings: []const types.ANFBinding,
    saved_scope_bindings: []const types.ANFBinding,
    terminal_assert_idx: ?usize = null,
    terminal_if_idx: ?usize = null,
    idx: usize = 0,
    awaiting_child: bool = false,

    /// Set up lowering `bindings` in `self`, now — immediately before the
    /// task's first step. `inherited_arrays` is the enclosing scope's
    /// array_literal metadata, which a branch arm's liveness must see (F-081).
    fn start(
        self: *LowerCtx,
        bindings: []const types.ANFBinding,
        terminal_assert: bool,
        inherited_arrays: ?*const std.StringHashMapUnmanaged([]const []const u8),
    ) LowerError!*BindingsTask {
        const t = try self.allocator.create(BindingsTask);
        t.* = .{ .ctx = self, .bindings = bindings, .saved_scope_bindings = self.scope_bindings };
        self.scope_bindings = bindings;
        errdefer t.destroy();

        self.local_bindings.clearRetainingCapacity();
        for (bindings) |binding| {
            try self.local_bindings.put(self.allocator, binding.name, {});
        }
        try self.computeLastUsesWithArrays(bindings, inherited_arrays);
        try self.extendLastUsesForHelpers(bindings, &self.last_uses);

        // Protect parent-scope refs from consume inside this scope: extend
        // their last-use index past the end of the bindings, mirroring TS
        // `outerProtectedRefs` handling in `lowerBindings`.
        if (self.outer_protected_refs) |protected| {
            var it = protected.iterator();
            while (it.next()) |entry| {
                try self.last_uses.put(self.allocator, entry.key_ptr.*, bindings.len);
            }
        }

        // Terminal-assert propagation mirrors TS reference compiler
        // (`05-stack-lower.ts` lowerBindings): if the last binding is an
        // `if`, mark it as the terminal-if point so its branches can
        // propagate `terminalAssert=true` to their last assert. Otherwise
        // only an assert that IS the last binding may leave its value as the
        // result (N-005): any later binding (e.g. a terminal asm() raw_script
        // with out_arity 1) pushes its own result, the cleanup NIPs the
        // assert's value away, and the check is never enforced. Such an
        // assert gets OP_VERIFY.
        var terminal_assert_idx: ?usize = null;
        var terminal_if_idx: ?usize = null;
        if (terminal_assert and bindings.len > 0) {
            const last_idx = bindings.len - 1;
            switch (bindings[last_idx].value) {
                .@"if" => terminal_if_idx = last_idx,
                .assert => terminal_assert_idx = last_idx,
                else => {},
            }
        }
        t.terminal_assert_idx = terminal_assert_idx;
        t.terminal_if_idx = terminal_if_idx;
        return t;
    }

    fn step(t: *BindingsTask) LowerError!?LowerTask {
        const self = t.ctx;
        const terminal_assert_idx = t.terminal_assert_idx;
        const terminal_if_idx = t.terminal_if_idx;
        if (t.awaiting_child) {
            t.awaiting_child = false;
            if (t.idx + 1 < t.bindings.len) try self.refuseUnreadResult(t.bindings[t.idx]);
            self.current_source_loc = null;
            t.idx += 1;
        }
        while (t.idx < t.bindings.len) : (t.idx += 1) {
            const idx = t.idx;
            const binding = t.bindings[idx];
            self.current_idx = idx;
            self.current_binding = &t.bindings[idx]; // F-0048
            self.scope_bindings = t.bindings; // F-0404: a loop body lowered before this binding set its own
            self.current_source_loc = binding.source_loc;
            const child: ?LowerTask = if (terminal_assert_idx != null and idx == terminal_assert_idx.?)
                switch (binding.value) {
                    .assert => |a| blk: {
                        try self.lowerAssertOp(binding.name, .{ .condition = a.value }, true);
                        break :blk null;
                    },
                    else => try self.lowerBindingTask(binding),
                }
            else if (terminal_if_idx != null and idx == terminal_if_idx.?)
                switch (binding.value) {
                    .@"if" => |ie| try self.startIfTask(binding.name, .{ .condition = ie.cond, .then_bindings = ie.then, .else_bindings = if (ie.@"else".len > 0) ie.@"else" else null, .results = ie.results }, true),
                    else => try self.lowerBindingTask(binding),
                }
            else
                try self.lowerBindingTask(binding);
            if (child) |c| {
                t.awaiting_child = true;
                return c;
            }
            self.current_source_loc = null;
        }
        return null;
    }

    fn destroy(t: *BindingsTask) void {
        t.ctx.scope_bindings = t.saved_scope_bindings;
        t.ctx.allocator.destroy(t);
    }
};

/// `inlineMethodCall` as a resumable task (N-264). `destroy` runs what the
/// recursive version's two `defer`s did, in the same order: restore the
/// caller's last_uses / force_copy_bindings / copy_ref_aliases (once they were
/// saved), then free the list of hidden names.
const InlineTask = struct {
    ctx: *LowerCtx,
    bind_name: []const u8,
    method: types.ANFMethod,
    /// X-0004 / X-0005: the names hidden from the helper and the suffix that
    /// hid them (see `hideCallerSlots`). The suffix and every renamed slot
    /// name are owned by `owned_push_data`.
    hidden_names: std.ArrayListUnmanaged([]const u8) = .empty,
    hidden_suffix: []const u8 = "",
    /// The names the helper owns.
    own_names: std.StringHashMapUnmanaged(void) = .empty,
    /// The slot origins its body lowers under, and the caller's, restored after it.
    slot_origins: std.StringHashMapUnmanaged(?[]const u8) = .empty,
    prev_origins: ?*const std.StringHashMapUnmanaged(?[]const u8) = null,
    saved: ?struct {
        last_uses: std.StringHashMapUnmanaged(usize),
        force_copy_bindings: std.StringHashMapUnmanaged(void),
        copy_ref_aliases: bool,
    } = null,
    body_lowered: bool = false,
    /// The protected-ref set the helper body lowers under (when `has_protected`),
    /// and the caller's own, restored after the body.
    protected: std.StringHashMapUnmanaged(void) = .empty,
    has_protected: bool = false,
    prev_protected: ?*const std.StringHashMapUnmanaged(void) = null,
    /// F-0130: the caller's `declared_arm`, cleared while the body lowers.
    prev_declared_arm: ?DeclaredArm = null,
    prev_in_inlined_helper: bool = false,
    /// F-0032: the caller's `live_at_end`, cleared while the body lowers.
    prev_live_at_end: ?*const std.StringHashMapUnmanaged(usize) = null,
    /// The caller's array metadata while the body lowers: the helper's arrays
    /// and the caller's share no names either way.
    prev_arrays: ?struct {
        elements: std.StringHashMapUnmanaged([]const []const u8),
        lengths: std.StringHashMapUnmanaged(usize),
    } = null,
    /// The caller's own bindings while the body lowers, for its `@ref:` aliases
    /// after the call: with the helper's names left there, each of them was
    /// copied and the original stayed on the stack.
    prev_local_bindings: ?std.StringHashMapUnmanaged(void) = null,
    prev_span_outputs: std.StringHashMapUnmanaged(void) = .empty,
    /// The slots below the helper's arguments (see `dropHelperLeftovers`).
    caller_slots: []const ?[]const u8 = &.{},

    fn restoreLocalBindings(t: *InlineTask) void {
        const prev = t.prev_local_bindings orelse return;
        t.ctx.local_bindings.deinit(t.ctx.allocator);
        t.ctx.local_bindings = prev;
        t.prev_local_bindings = null;
        t.ctx.span_outputs.deinit(t.ctx.allocator);
        t.ctx.span_outputs = t.prev_span_outputs;
    }

    fn restoreArrays(t: *InlineTask) void {
        const prev = t.prev_arrays orelse return;
        const self = t.ctx;
        var it = self.array_elements.valueIterator();
        while (it.next()) |elems| self.allocator.free(elems.*);
        self.array_elements.deinit(self.allocator);
        self.array_lengths.deinit(self.allocator);
        self.array_elements = prev.elements;
        self.array_lengths = prev.lengths;
        t.prev_arrays = null;
    }

    fn step(t: *InlineTask) LowerError!?LowerTask {
        if (!t.body_lowered) {
            t.body_lowered = true;
            if (t.has_protected) t.ctx.outer_protected_refs = &t.protected;
            // F-0130: the helper's own bindings are not rebindings of the
            // caller's names, even where they share one. See
            // `dropRebindPredecessors`.
            t.prev_declared_arm = t.ctx.declared_arm;
            t.prev_in_inlined_helper = t.ctx.in_inlined_helper;
            t.ctx.declared_arm = null;
            t.ctx.in_inlined_helper = true;
            t.prev_live_at_end = t.ctx.live_at_end;
            t.ctx.live_at_end = null;
            t.prev_arrays = .{ .elements = t.ctx.array_elements, .lengths = t.ctx.array_lengths };
            t.ctx.array_elements = .empty;
            t.ctx.array_lengths = .empty;
            t.prev_local_bindings = t.ctx.local_bindings;
            t.ctx.local_bindings = .empty;
            t.prev_span_outputs = t.ctx.span_outputs;
            t.ctx.span_outputs = .empty;
            t.prev_origins = t.ctx.slot_origins;
            t.ctx.slot_origins = &t.slot_origins;
            return .{ .bindings = try BindingsTask.start(t.ctx, t.method.body, false, null) };
        }
        t.restoreArrays();
        t.ctx.live_at_end = t.prev_live_at_end;
        t.ctx.in_inlined_helper = t.prev_in_inlined_helper;
        t.ctx.declared_arm = t.prev_declared_arm;
        t.ctx.outer_protected_refs = t.prev_protected;
        t.ctx.slot_origins = t.prev_origins;
        try t.ctx.inlineMethodCallTail(t);
        return null;
    }

    fn destroy(t: *InlineTask) void {
        const self = t.ctx;
        t.restoreArrays();
        t.restoreLocalBindings();
        self.allocator.free(t.caller_slots);
        if (self.outer_protected_refs == @as(?*const std.StringHashMapUnmanaged(void), &t.protected)) {
            self.outer_protected_refs = t.prev_protected;
        }
        t.protected.deinit(self.allocator);
        if (self.slot_origins == @as(?*const std.StringHashMapUnmanaged(?[]const u8), &t.slot_origins)) {
            self.slot_origins = t.prev_origins;
        }
        t.slot_origins.deinit(self.allocator);
        t.own_names.deinit(self.allocator);
        if (t.saved) |saved| {
            self.force_copy_bindings.deinit(self.allocator);
            self.force_copy_bindings = saved.force_copy_bindings;
            self.last_uses.deinit(self.allocator);
            self.last_uses = saved.last_uses;
            self.copy_ref_aliases = saved.copy_ref_aliases;
        }
        t.hidden_names.deinit(self.allocator);
        self.allocator.destroy(t);
    }
};

/// `lowerIfExpr` as a resumable task (N-264). `destroy` runs what the
/// recursive version's `defer`s did: deinit both arm contexts and the
/// protected-ref / pre-if-name / base-stack snapshots.
/// F-0130: what the arm of an `if` that declares results knows about that
/// `if`: how often the parent holds each name (owned by the `IfTask`), and the
/// declared results.
const DeclaredArm = struct {
    parent_counts: *const std.StringHashMapUnmanaged(usize),
    results: []const []const u8,
};

const IfTask = struct {
    parent: *LowerCtx,
    bind_name: []const u8,
    ie: types.ANFIfExpr,
    terminal_assert: bool,
    base_stack: StackMap = .{},
    /// How often the parent holds each name when the arms begin (F-0130, F-0032).
    parent_counts: std.StringHashMapUnmanaged(usize) = .empty,
    /// F-0032: names an enclosing loop reads again although nothing after this
    /// `if` in its body does, unless the rest of the body rebinds them, and for
    /// each arm its `live_at_end`.
    live_after: std.StringHashMapUnmanaged(void) = .empty,
    then_live_at_end: std.StringHashMapUnmanaged(usize) = .empty,
    else_live_at_end: std.StringHashMapUnmanaged(usize) = .empty,
    pre_if_names: std.StringHashMapUnmanaged(void) = .empty,
    protected_refs: std.StringHashMapUnmanaged(void) = .empty,
    then_ctx: LowerCtx,
    else_ctx: LowerCtx,
    phase: u8 = 0,

    fn step(t: *IfTask) LowerError!?LowerTask {
        switch (t.phase) {
            0 => {
                t.phase = 1;
                return .{ .bindings = try BindingsTask.start(&t.then_ctx, t.ie.then_bindings, t.terminal_assert, &t.parent.array_elements) };
            },
            1 => {
                t.phase = 2;
                try t.parent.lowerIfMid(t);
                const else_bindings = t.ie.else_bindings orelse &.{};
                return .{ .bindings = try BindingsTask.start(&t.else_ctx, else_bindings, t.terminal_assert, &t.parent.array_elements) };
            },
            else => {
                try t.parent.lowerIfTail(t);
                try t.parent.forgetArmArrays(t.ie.then_bindings);
                try t.parent.forgetArmArrays(t.ie.else_bindings orelse &.{});
                return null;
            },
        }
    }

    /// F-0032: whether `name` is read after this `if`: by the code that follows
    /// it, or by a later lap of an enclosing loop.
    fn readLater(t: *const IfTask, name: []const u8) bool {
        return t.protected_refs.contains(name) or t.live_after.contains(name);
    }

    fn destroy(t: *IfTask) void {
        const allocator = t.parent.allocator;
        t.else_ctx.deinit();
        t.then_ctx.deinit();
        t.protected_refs.deinit(allocator);
        t.pre_if_names.deinit(allocator);
        t.else_live_at_end.deinit(allocator);
        t.then_live_at_end.deinit(allocator);
        t.live_after.deinit(allocator);
        t.parent_counts.deinit(allocator);
        t.base_stack.deinit(allocator);
        allocator.destroy(t);
    }
};

/// `lowerForLoop` as a resumable task (N-264). `destroy` runs what the
/// recursive version's `defer`s did: restore the enclosing local_bindings /
/// force_copy_bindings (once they were saved) and free the outer-ref sets.
const LoopTask = struct {
    ctx: *LowerCtx,
    bind_name: []const u8,
    fl: types.ANFForLoop,
    outer_refs: std.StringHashMapUnmanaged(void) = .empty,
    outer_arrays: std.StringHashMapUnmanaged([]const []const u8) = .empty,
    saved: ?struct {
        local_bindings: std.StringHashMapUnmanaged(void),
        force_copy_bindings: std.StringHashMapUnmanaged(void),
    } = null,
    loop_binding_index: usize = 0,
    /// Current iteration, and body index within it (null: not begun).
    n: u32 = 0,
    j: ?usize = null,
    enclosing_last_uses: std.StringHashMapUnmanaged(usize) = .empty,
    loop_loc: ?types.SourceLocation = null,
    awaiting_child: bool = false,
    /// F-0165: slots named like the iterator before this lap pushed it.
    shadowed: usize = 0,
    /// F-0032: see the set-up in `startLoopTask`.
    reaching: std.StringHashMapUnmanaged(void) = .empty,
    live_mid: std.StringHashMapUnmanaged(void) = .empty,
    live_final: std.StringHashMapUnmanaged(void) = .empty,
    end_of_mid_lap: std.StringHashMapUnmanaged(usize) = .empty,
    end_of_final_lap: std.StringHashMapUnmanaged(usize) = .empty,
    drop_superseded: std.StringHashMapUnmanaged(usize) = .empty,
    prev_live_at_end: ?*const std.StringHashMapUnmanaged(usize) = null,

    /// F-0032: the body binding `name` has just been lowered.
    fn dropSuperseded(t: *LoopTask, name: []const u8) !void {
        if (t.drop_superseded.get(name)) |held| try t.ctx.dropSupersededSlots(name, held);
    }

    fn step(t: *LoopTask) LowerError!?LowerTask {
        const self = t.ctx;
        const fl = &t.fl;
        if (t.awaiting_child) {
            t.awaiting_child = false;
            try self.refuseUnreadResult(fl.body_bindings[t.j.?]);
            try self.dropRebindPredecessors(fl.body_bindings[t.j.?].name); // F-0130
            try t.dropSuperseded(fl.body_bindings[t.j.?].name);
            self.current_source_loc = t.loop_loc;
            t.j = t.j.? + 1;
        }
        while (true) {
            if (t.j == null) {
                if (t.n >= fl.count) break;
                const n = t.n;
                    // Iteration `n` binds `start + n*step` (issue #121). Zero-start
                    // counting-up loops (start=0, step=1) reduce to `n`, preserving the
                    // historical byte-for-byte lowering.
                    // F-0024: summed in i128. `start` is an i64 at either
                    // extreme of its range on the `--ir` path, so the i64 sum
                    // overflowed (an abort in safe builds, undefined behaviour
                    // in ReleaseFast). A value outside i64 takes the
                    // arbitrary-precision push, matching the Go tier's bytes.
                    const iter_val: i128 = @as(i128, fl.start) + @as(i128, n) * fl.step;
                    // F-0165: slots already carrying the iterator's name belong to an
                    // enclosing scope (an inlined helper's loop named like a caller local).
                    t.shadowed = self.stack.count(fl.var_name);
                    try self.emitPushConstInteger(iter_val);
                    try self.stack.push(self.allocator, fl.var_name);
                    self.trackDepth();

                    t.enclosing_last_uses = self.last_uses;
                    const enclosing_last_uses = &t.enclosing_last_uses;
                    self.last_uses = .empty;
                    try self.computeLastUsesWithArrays(fl.body_bindings, &t.outer_arrays);
                    try self.extendLastUsesForHelpers(fl.body_bindings, &self.last_uses);

                    // Prevent outer-scope refs from being consumed by pinning their
                    // last-use past every body binding index:
                    //  - in non-final iterations: always (the next iteration re-reads);
                    //  - in the FINAL iteration: only when the enclosing scope still
                    //    references the ref AFTER the loop. Previously the final
                    //    iteration consumed every outer ref at its last body use, so a
                    //    method param (or const) referenced after the loop was gone
                    //    from the stack and was silently lowered to an OP_0 — the
                    //    script compiled and the env interpreter passed, but the
                    //    emitted Script failed on chain (silent interpreter/Script
                    //    divergence).
                    const is_final_iteration = (n == fl.count - 1);
                    var outer_it = t.outer_refs.iterator();
                    while (outer_it.next()) |entry| {
                        const ref = entry.key_ptr.*;
                        const used_after_loop = if (enclosing_last_uses.get(ref)) |lu|
                            lu > t.loop_binding_index
                        else
                            false;
                        if (!is_final_iteration or used_after_loop) {
                            try self.last_uses.put(self.allocator, ref, fl.body_bindings.len);
                        }
                    }
                    const live = if (is_final_iteration) &t.live_final else &t.live_mid;
                    var reaching_it = t.reaching.keyIterator();
                    while (reaching_it.next()) |k| {
                        if (live.contains(k.*)) try self.last_uses.put(self.allocator, k.*, fl.body_bindings.len);
                    }
                    t.prev_live_at_end = self.live_at_end;
                    self.live_at_end = if (is_final_iteration) &t.end_of_final_lap else &t.end_of_mid_lap;

                    // F-259: each body binding's ops carry that binding's own location
                    // (a binding without one keeps the loop's). The iteration-variable
                    // push above and the cleanup below stay on the loop's location.
                t.loop_loc = self.current_source_loc;
                t.j = 0;
            }
            while (t.j.? < fl.body_bindings.len) {
                const idx = t.j.?;
                const binding = fl.body_bindings[idx];
                self.current_idx = idx;
                self.current_binding = null; // F-0048: a loop body never consumes state
                self.scope_bindings = fl.body_bindings; // F-0404
                if (binding.source_loc) |loc| self.current_source_loc = loc;
                const child = self.lowerBindingTask(binding) catch |err| {
                    self.current_source_loc = t.loop_loc;
                    return err;
                };
                if (child) |c| {
                    t.awaiting_child = true;
                    return c;
                }
                try self.dropRebindPredecessors(binding.name); // F-0130
                try t.dropSuperseded(binding.name);
                self.current_source_loc = t.loop_loc;
                t.j = idx + 1;
            }
            self.last_uses.deinit(self.allocator);
            self.last_uses = t.enclosing_last_uses;
            self.live_at_end = t.prev_live_at_end;

                // Remove iteration variable if still on stack.
                //
                // R-186 / R-292: it is not always on TOP when the body leaves it
                // behind. A body whose last binding LEAVES a value — the
                // accumulator `sum = sum + x`, which rebinds `sum` in place and ends
                // holding it — buries the iteration variable one slot down. Dropping
                // only at depth 0 left one slot behind per iteration, until the leak
                // alone crossed the peers' MAX_STACK_DEPTH and they refused a
                // contract with a working set of three. `removeBranchValueAtDepth`
                // is the same removal `drainBranchPrivateResidue` uses.
                //
                // F-0165: inside an inlined helper, only when the body left the
                // iterator's OWN slot. A name lookup alone also finds an enclosing
                // slot of the same name — the caller's local — and dropped it once
                // the body had consumed the iterator. The iterator is pushed above
                // every such slot and every lookup of the name resolves to it while
                // it lives, so when the count exceeds `shadowed` the shallowest
                // match is the iterator. With no collision `shadowed` is 0: the old
                // condition. Outside a helper the name test is kept as it was: the
                // frontend alpha-renames a same-method collision (N-046), so only
                // hand-built --ir reaches one, and its pinned bytes (F-0092) stay put.
                const own_slot_left = if (self.in_inlined_helper)
                    self.stack.count(fl.var_name) > t.shadowed
                else
                    self.stack.findDepth(fl.var_name) != null;
                if (own_slot_left) {
                    if (self.stack.findDepth(fl.var_name)) |d| {
                        try LowerCtx.removeBranchValueAtDepth(self, d);
                    }
                }
            t.n += 1;
            t.j = null;
        }
        return null;
    }

    fn destroy(t: *LoopTask) void {
        const self = t.ctx;
        if (t.saved) |saved| {
            self.local_bindings.deinit(self.allocator);
            self.local_bindings = saved.local_bindings;
            self.force_copy_bindings.deinit(self.allocator);
            self.force_copy_bindings = saved.force_copy_bindings;
        }
        if (self.live_at_end) |live| {
            if (live == &t.end_of_mid_lap or live == &t.end_of_final_lap) self.live_at_end = t.prev_live_at_end;
        }
        t.drop_superseded.deinit(self.allocator);
        t.end_of_final_lap.deinit(self.allocator);
        t.end_of_mid_lap.deinit(self.allocator);
        t.live_final.deinit(self.allocator);
        t.live_mid.deinit(self.allocator);
        t.reaching.deinit(self.allocator);
        t.outer_arrays.deinit(self.allocator);
        t.outer_refs.deinit(self.allocator);
        self.allocator.destroy(t);
    }
};

/// N-343: a sealed run of a `LowerCtx`'s instruction stream, owned by
/// `inst_allocator`. A context's stream is its `sealed` list followed by
/// its open `instructions` tail. Splicing a branch arm into its parent links
/// the arm's chunks in rather than copying them, so an instruction is copied
/// into a buffer once for the arm it was emitted in and once more when the
/// method is flattened, not once per enclosing `if`. No chunk is empty.
const Chunk = struct {
    insts: []types.StackInstruction,
    locs: []?types.SourceLocation,
    next: ?*Chunk = null,
    /// Set on the one-instruction `OP_IF` chunk of a conditional whose arms
    /// both reached a peephole fixed point: this chunk through `frozen_end`
    /// (its `OP_ENDIF` chunk) is the whole `OP_IF … OP_ENDIF` span, and no
    /// peephole pass can change it, so `optimizeArm` steps over it. See
    /// `optimizeArm` for why that is exact.
    frozen_end: ?*Chunk = null,
};

/// A linked list of chunks; `head == null` iff it is empty.
const ChunkList = struct {
    head: ?*Chunk = null,
    tail: ?*Chunk = null,

    fn append(list: *ChunkList, c: *Chunk) void {
        if (list.tail) |t| t.next = c else list.head = c;
        list.tail = c;
    }

    fn appendList(list: *ChunkList, other: ChunkList) void {
        const h = other.head orelse return;
        if (list.tail) |t| t.next = h else list.head = h;
        list.tail = other.tail;
    }

    fn deinit(list: *ChunkList, allocator: Allocator) void {
        var it = list.head;
        while (it) |c| {
            it = c.next;
            allocator.free(c.insts);
            allocator.free(c.locs);
            allocator.destroy(c);
        }
        list.* = .{};
    }
};

/// N-343: one branch arm after `optimizeArm`. `converged` is false when the
/// peephole's iteration cap, not a fixed point, ended some part of it.
const ArmOut = struct {
    chunks: ChunkList,
    converged: bool,
};

/// Whether an `if` arm or loop body inside `value`, at any depth, binds `name`,
/// or a loop iterates it.
fn bindsNested(value: types.ANFValue, name: []const u8) bool {
    switch (value) {
        .@"if" => |ie| return bindsName(ie.then, name) or bindsName(ie.@"else", name),
        .loop => |lp| return std.mem.eql(u8, lp.iter_var, name) or bindsName(lp.body, name),
        else => return false,
    }
}

fn bindsName(bindings: []const types.ANFBinding, name: []const u8) bool {
    for (bindings) |b| {
        if (std.mem.eql(u8, b.name, name) or bindsNested(b.value, name)) return true;
    }
    return false;
}

const LowerCtx = struct {
    allocator: Allocator,
    /// N-280: owns `instructions`, `instruction_source_locs` and the arms'
    /// peephole buffers. `allocator` is the compile ARENA, which never frees:
    /// every `if` arm's flattened list, its peephole copies and its splice
    /// into the parent stayed resident, one copy of each nested instruction
    /// per enclosing `if` — memory quadratic in nesting depth (1.65 GB RSS
    /// at 960 nested ifs, past 8 GB at 3,840). On a freeing allocator each
    /// arm's buffers are released once spliced. Nothing outlives its
    /// `LowerCtx`: `lower` dupes the method's final list into `allocator`
    /// before `deinit`.
    inst_allocator: Allocator = std.heap.smp_allocator,
    /// N-343: the part of the stream sealed off before the last spliced
    /// conditional, on `inst_allocator`. `instructions` is what follows it.
    sealed: ChunkList = .{},
    instructions: std.ArrayListUnmanaged(types.StackInstruction),
    /// Parallel to `instructions`: source location for each emitted instruction.
    instruction_source_locs: std.ArrayListUnmanaged(?types.SourceLocation),
    stack: StackMap,
    program: types.ANFProgram,
    last_uses: std.StringHashMapUnmanaged(usize),
    local_bindings: std.StringHashMapUnmanaged(void),
    force_copy_bindings: std.StringHashMapUnmanaged(void),
    /// Tracks the number of elements in array literal bindings so that
    /// consumers like checkMultiSig can emit the count push. Mirrors TS
    /// `arrayLengths` in `05-stack-lower.ts`.
    array_lengths: std.StringHashMapUnmanaged(usize),
    /// Tracks the element refs of array literal bindings so that consumers
    /// like checkMultiSig can bring each element to TOS at the use site.
    /// Mirrors TS `arrayElements` in `05-stack-lower.ts`.
    array_elements: std.StringHashMapUnmanaged([]const []const u8),
    /// Element slices dropped from `array_elements`. Freed with the context, not
    /// before: a `LoopTask`'s snapshot may still borrow them.
    retired_elements: std.ArrayListUnmanaged([]const []const u8) = .empty,
    owned_push_data: std.ArrayListUnmanaged([]u8),
    scope_bindings: []const types.ANFBinding,
    copy_ref_aliases: bool,
    current_idx: usize,
    in_branch: bool,
    /// F-0130: also set on the arms of an `if` without results that is nested
    /// in such an arm (its own, empty, results apply).
    /// F-0130: set on the arm of an `if` that declares results. Null everywhere
    /// else, and while an inlined helper's body is lowered. See
    /// `dropRebindPredecessors`.
    declared_arm: ?DeclaredArm = null,
    /// F-0130: true while an inlined helper's body is lowered, and in every
    /// arm context created under it. An `if` there never sets `declared_arm`:
    /// the helper's bindings are numbered from `t0` again, so a name its loop
    /// body binds can also name a slot of the CALLER that is live across the
    /// call.
    in_inlined_helper: bool = false,
    /// True when the public method being lowered reaches an `asm()` span that
    /// pops slots (`raw_script` with `in_arity` above 0), in every arm context
    /// too. Such a span finds its operands by position, so an inlined helper may
    /// leave only its result. See `dropHelperLeftovers`.
    slots_read_by_position: bool = false,
    /// Names of slots that hold an output of an `asm()` span, in the method being
    /// lowered. A call or an `if` whose result is such a slot adds its own name,
    /// so the output is still known after it was renamed.
    span_outputs: std.StringHashMapUnmanaged(void) = .empty,
    /// Names of the slots that `asm()` spans popped in this context, without the
    /// own slots of inlined helpers. `lowerIfTail` keeps those the arm
    /// inherited.
    span_pops: std.ArrayListUnmanaged(?[]const u8) = .empty,
    /// While helpers are inlined in this context: the name a slot had in the body
    /// the context lowers, or null for a slot that one of the helpers owns. A name
    /// that is not in the map stands for itself. Owned by the `InlineTask`.
    slot_origins: ?*const std.StringHashMapUnmanaged(?[]const u8) = null,
    /// How many outputs of `asm()` spans helpers left; numbers the next one.
    helper_outputs: usize = 0,
    /// F-0032: enclosing-loop locals whose value at the end of the sequence
    /// being lowered is read again, by the next lap or after the loop. The
    /// last-use map does not say so for a name the sequence does not read last,
    /// so `lowerIfExpr` checks this map before it lets a stale copy of such a
    /// name win. Owned by the `LoopTask` / `IfTask`. Emits nothing.
    live_at_end: ?*const std.StringHashMapUnmanaged(usize) = null,
    /// In an `if` arm: how often the parent held each name when the arm began.
    /// Owned by the `IfTask`.
    parent_counts: ?*const std.StringHashMapUnmanaged(usize) = null,
    /// Refs from the enclosing scope that must not be consumed inside branches
    /// (used by lowerIfExpr to protect outer values). Mirrors TS
    /// `outerProtectedRefs` — a pointer so it can be shared without copying.
    outer_protected_refs: ?*const std.StringHashMapUnmanaged(void) = null,
    /// Memo for `helperOuterReads`, per private method name. A branch-arm
    /// context points `shared_helper_reads` at its parent's, so one contract
    /// computes each helper's reads once.
    helper_reads_memo: std.StringHashMapUnmanaged(NameSet) = .empty,
    shared_helper_reads: ?*std.StringHashMapUnmanaged(NameSet) = null,
    /// F-0048: for each `getStateScript()` in the method body or an `if` arm
    /// of it (keyed by the binding's address in its ANF slice), the mutable
    /// properties it may CONSUME -- those no later binding reads. A branch-arm
    /// context points `shared_gss` at its parent's. A call not in the map
    /// (loop body, inlined helper) copies every slot.
    gss_consumable: GssMap = .empty,
    shared_gss: ?*const GssMap = null,
    /// The binding `BindingsTask` is lowering (null inside a loop body).
    current_binding: ?*const types.ANFBinding = null,
    updated_props: std.StringHashMapUnmanaged(void),
    max_depth: u32,
    /// Method params whose names collide with a MUTABLE property, mapped to the
    /// reserved stack-slot name their witness value lives under (issue #130).
    /// deserialize_state pushes each mutable property onto the stack under its
    /// own name, so a same-named param slot would otherwise be shadowed and
    /// lowerLoadParam would read the stale deserialized state. Empty for the
    /// common no-collision case (byte-identical output).
    renamed_params: std.StringHashMapUnmanaged([]const u8),
    /// Current ANF binding's source location — set before processing each binding.
    current_source_loc: ?types.SourceLocation = null,
    /// N-467: nesting depth of the open `openIfOp` blocks, and the location
    /// the outermost one suspended.
    if_op_depth: u32 = 0,
    if_op_loc: ?types.SourceLocation = null,
    /// R-010, contract-level: true when ANY public method of this contract
    /// authenticates a `_codePart` witness, so the emitter puts ONE
    /// OP_CODESEPARATOR at offset 1 of the locking script and
    /// `lowerCheckPreimage` must NOT emit a per-method one.
    script_level_code_separator: bool = false,

    fn init(allocator: Allocator, program: types.ANFProgram) LowerCtx {
        return .{
            .allocator = allocator,
            .instructions = .empty,
            .instruction_source_locs = .empty,
            .stack = .{},
            .program = program,
            .last_uses = .empty,
            .local_bindings = .empty,
            .force_copy_bindings = .empty,
            .array_lengths = .empty,
            .array_elements = .empty,
            .owned_push_data = .empty,
            .scope_bindings = &.{},
            .copy_ref_aliases = false,
            .current_idx = 0,
            .in_branch = false,
            .updated_props = .empty,
            .max_depth = 0,
            .renamed_params = .empty,
        };
    }

    fn deinit(self: *LowerCtx) void {
        self.sealed.deinit(self.inst_allocator);
        self.instructions.deinit(self.inst_allocator);
        self.instruction_source_locs.deinit(self.inst_allocator);
        self.stack.deinit(self.allocator);
        self.last_uses.deinit(self.allocator);
        self.local_bindings.deinit(self.allocator);
        self.force_copy_bindings.deinit(self.allocator);
        self.span_outputs.deinit(self.allocator);
        self.span_pops.deinit(self.allocator);
        self.array_lengths.deinit(self.allocator);
        // Free the element slice arrays (the inner []const u8 strings are
        // owned by the ANF program, not by us).
        var it_ae = self.array_elements.iterator();
        while (it_ae.next()) |entry| {
            self.allocator.free(entry.value_ptr.*);
        }
        self.array_elements.deinit(self.allocator);
        for (self.retired_elements.items) |elems| self.allocator.free(elems);
        self.retired_elements.deinit(self.allocator);
        for (self.owned_push_data.items) |data| self.allocator.free(data);
        self.owned_push_data.deinit(self.allocator);
        self.updated_props.deinit(self.allocator);
        self.renamed_params.deinit(self.allocator);
        var it_hr = self.helper_reads_memo.valueIterator();
        while (it_hr.next()) |set| set.deinit(self.allocator);
        self.helper_reads_memo.deinit(self.allocator);
        var it_gss = self.gss_consumable.valueIterator();
        while (it_gss.next()) |set| set.deinit(self.allocator);
        self.gss_consumable.deinit(self.allocator);
    }

    fn gssMap(self: *const LowerCtx) *const GssMap {
        return self.shared_gss orelse &self.gss_consumable;
    }

    /// The caller-scope slots `method` reads (see `helperOuterReads`).
    fn helperReadsMemo(self: *LowerCtx) *std.StringHashMapUnmanaged(NameSet) {
        return self.shared_helper_reads orelse &self.helper_reads_memo;
    }

    fn helperReads(self: *LowerCtx, method: types.ANFMethod) Allocator.Error!*const NameSet {
        return helperOuterReads(self.allocator, self.program, method, self.helperReadsMemo());
    }

    /// A `method_call` to a private method at binding `i` (anywhere inside
    /// it, if arms and loop bodies included) is a use, at `i`, of every
    /// caller-scope slot the helper reads, so the caller keeps that slot on
    /// the stack through the call. Only ever moves a last use LATER, and only
    /// for a slot a helper reads. N-264: an explicit work list over the
    /// nesting. Mirrors extendLastUsesForHelpers.
    fn extendLastUsesForHelpers(self: *LowerCtx, bindings: []const types.ANFBinding, last_uses: *std.StringHashMapUnmanaged(usize)) Allocator.Error!void {
        var work: std.ArrayListUnmanaged(types.ANFValue) = .empty;
        defer work.deinit(self.allocator);
        for (bindings, 0..) |b, i| {
            work.clearRetainingCapacity();
            try work.append(self.allocator, b.value);
            while (work.pop()) |v| {
                switch (v) {
                    .method_call => |mc| {
                        const callee = findPrivateMethod(self.program.methods, mc.method) orelse continue;
                        const reads = try self.helperReads(callee);
                        var it = reads.iterator();
                        while (it.next()) |e| {
                            const n = e.key_ptr.*;
                            const later = if (last_uses.get(n)) |last| last < i else true;
                            if (later) try last_uses.put(self.allocator, n, i);
                        }
                    },
                    .@"if" => |ie| {
                        for (ie.then) |x| try work.append(self.allocator, x.value);
                        for (ie.@"else") |x| try work.append(self.allocator, x.value);
                    },
                    .loop => |lp| {
                        for (lp.body) |x| try work.append(self.allocator, x.value);
                    },
                    else => {},
                }
            }
        }
    }

    fn trackDepth(self: *LowerCtx) void {
        const d: u32 = @intCast(self.stack.depth());
        if (d > self.max_depth) self.max_depth = d;
    }

    fn cleanupExcessStack(self: *LowerCtx) !void {
        if (self.stack.depth() <= 1) return;
        const excess = self.stack.depth() - 1;
        var i: usize = 0;
        while (i < excess) : (i += 1) {
            try self.emitOp(.op_nip);
            try self.stack.removeAtDepth(self.allocator, 1);
        }
    }

    // ========================================================================
    // Emit helpers
    // ========================================================================

    fn emit(self: *LowerCtx, inst: types.StackInstruction) !void {
        try self.instructions.append(self.inst_allocator, inst);
        try self.instruction_source_locs.append(self.inst_allocator, self.current_source_loc);
        // F-0815: sample the depth at every instruction, as every peer's
        // `emitOp` does, so a transient slot (the index OP_ROLL / OP_PICK
        // consume) counts toward the maximum.
        self.trackDepth();
    }

    fn emitOp(self: *LowerCtx, op: Opcode) !void {
        try self.emit(.{ .op = op });
    }

    /// N-467: OP_IF of what TS builds as an `if` StackOp (not a raw OP_IF
    /// opcode). Only the OP_IF carries the binding's location; the arm ops
    /// and OP_ELSE / OP_ENDIF carry none, as in TS, and the emitter lets an
    /// arm's first op inherit the if's. Pair with `closeIfOp`.
    fn openIfOp(self: *LowerCtx) !void {
        try self.emitOp(.op_if);
        if (self.if_op_depth == 0) {
            self.if_op_loc = self.current_source_loc;
            self.current_source_loc = null;
        }
        self.if_op_depth += 1;
    }

    fn closeIfOp(self: *LowerCtx) !void {
        try self.emitOp(.op_endif);
        self.if_op_depth -= 1;
        if (self.if_op_depth == 0) self.current_source_loc = self.if_op_loc;
    }

    fn emitPushInt(self: *LowerCtx, n: i64) !void {
        try self.emit(.{ .push_int = n });
    }

    /// Emit a push for a decimal-string-encoded big integer (overflows `i64`).
    /// The decoder side handles converting the canonical decimal text into
    /// little-endian sign-magnitude bytes; see `encodeScriptNumberFromDecimal`.
    fn emitPushBigIntDecimal(self: *LowerCtx, decimal: []const u8) !void {
        try self.emit(.{ .push_big_int_decimal = decimal });
    }

    /// Emit a push for a `ConstValue.integer` (issue #162).
    ///
    /// `ConstValue.integer` is `i128` while `emitPushInt` takes `i64`, and the
    /// constant folder legitimately produces values between the two — the
    /// product of two `i64`-max literals needs 126 bits. This routes anything
    /// outside `i64` to the arbitrary-precision decimal push the tier already
    /// has, so the emitted bytes match the other six tiers.
    ///
    /// The call sites previously narrowed with an unchecked `@intCast`, which
    /// aborted the whole process ("integer does not fit in destination type",
    /// exit 134) with no diagnostic and no source location.
    fn emitPushConstInteger(self: *LowerCtx, n: i128) !void {
        if (n >= std.math.minInt(i64) and n <= std.math.maxInt(i64)) {
            return self.emitPushInt(@intCast(n));
        }
        const decimal = try std.fmt.allocPrint(self.allocator, "{d}", .{n});
        try self.owned_push_data.append(self.allocator, decimal);
        try self.emitPushBigIntDecimal(decimal);
    }

    fn emitPushBool(self: *LowerCtx, b: bool) !void {
        try self.emit(.{ .push_bool = b });
    }

    fn emitPushData(self: *LowerCtx, data: []const u8) !void {
        try self.emit(.{ .push_data = data });
    }

    fn emitOwnedPushData(self: *LowerCtx, data: []u8) !void {
        try self.owned_push_data.append(self.allocator, data);
        try self.emitPushData(data);
    }

    fn emitPushHexString(self: *LowerCtx, hex: []const u8) !void {
        if (hex.len % 2 != 0) return LowerError.UnsupportedOperation;
        const decoded = try self.allocator.alloc(u8, hex.len / 2);
        _ = std.fmt.hexToBytes(decoded, hex) catch return LowerError.UnsupportedOperation;
        try self.emitOwnedPushData(decoded);
    }

    fn emitSwapTracked(self: *LowerCtx) !void {
        try self.emitOp(.op_swap);
        const top = self.stack.pop();
        const next = self.stack.pop();
        try self.stack.push(self.allocator, top);
        try self.stack.push(self.allocator, next);
    }

    /// N-343: move the open `instructions` tail onto the end of `sealed` as
    /// one chunk. The two arrays travel together: `emit` keeps them equal in
    /// length and read by index, and a chunk carries both, so the source
    /// locations stay attached to their instructions (`IfElse.runar.ts` once
    /// mapped its then-arm's `OP_DUP OP_NIP` to line 18 when they did not).
    fn sealTail(self: *LowerCtx) !void {
        std.debug.assert(self.instructions.items.len == self.instruction_source_locs.items.len);
        if (self.instructions.items.len == 0) return;
        const c = try self.inst_allocator.create(Chunk);
        errdefer self.inst_allocator.destroy(c);
        const insts = try self.instructions.toOwnedSlice(self.inst_allocator);
        errdefer self.inst_allocator.free(insts);
        const locs = try self.instruction_source_locs.toOwnedSlice(self.inst_allocator);
        c.* = .{ .insts = insts, .locs = locs };
        self.sealed.append(c);
    }

    /// The context's whole stream, flattened into one pair of slices on
    /// `allocator` (`lower` hands them to the method).
    fn flattenStream(self: *LowerCtx, allocator: Allocator) !struct {
        insts: []types.StackInstruction,
        locs: []?types.SourceLocation,
    } {
        try self.sealTail();
        var n: usize = 0;
        var it = self.sealed.head;
        while (it) |c| : (it = c.next) n += c.insts.len;
        const insts = try allocator.alloc(types.StackInstruction, n);
        errdefer allocator.free(insts);
        const locs = try allocator.alloc(?types.SourceLocation, n);
        var at: usize = 0;
        it = self.sealed.head;
        while (it) |c| : (it = c.next) {
            @memcpy(insts[at..][0..c.insts.len], c.insts);
            @memcpy(locs[at..][0..c.locs.len], c.locs);
            at += c.insts.len;
        }
        return .{ .insts = insts, .locs = locs };
    }

    /// N-100: run the peephole over ONE branch arm, while the arm is still a
    /// separate instruction stream. See the call site in `lowerIfTail` for
    /// why the `else` clause's existence has to be decided on the optimized
    /// body. Consumes the arm's stream.
    ///
    /// N-343: a nested conditional that was already optimized as part of an
    /// inner arm, and whose arms both converged, is stepped over instead of
    /// being optimized again — re-scanning (and re-copying) it at every
    /// enclosing level made compile time quadratic in nesting depth. The
    /// pieces between such spans are optimized one at a time. This returns
    /// exactly what optimizing the arm's flattened stream would:
    ///   - No peephole rule matches `OP_IF`, `OP_ELSE` or `OP_ENDIF` at any
    ///     window position (every position of every rule requires a literal
    ///     push, a canonical-bool producer, or one of a fixed set of other
    ///     opcodes). A window that reaches one of them never fires, so a pass
    ///     over a stream is the concatenation of independent passes over the
    ///     runs between those opcodes, and running the fixed-point loop on the
    ///     whole stream gives each run exactly the passes it would get alone:
    ///     until it stops changing, or `max_iterations`.
    ///   - A frozen span starts with `OP_IF`, ends with `OP_ENDIF`, and every
    ///     run inside it is already a fixed point, so the loop leaves it
    ///     unchanged, and splitting the arm at the span's ends splits it only
    ///     at those opcodes.
    /// A conditional is frozen only when every piece of both its arms
    /// converged; one stopped by the iteration cap is still optimized again by
    /// the enclosing arm, as before.
    ///
    /// `peephole.optimizeOpsAndLocs` carries the arbitrary-precision constant
    /// folder's
    /// error set, which is wider than `LowerError`. Only `OutOfMemory` is
    /// reachable from here — the folder's `InvalidBase` comes from a `setString`
    /// call this module always makes in base 10 — so the rest is funnelled into
    /// `UnsupportedOperation` rather than widening `LowerError`, and logged so
    /// it cannot vanish silently.
    fn optimizeArm(
        ctx: *LowerCtx,
        arm_label: []const u8,
        bind_name: []const u8,
    ) LowerError!ArmOut {
        try ctx.sealTail();
        const ia = ctx.inst_allocator;
        var in = ctx.sealed;
        ctx.sealed = .{};
        defer in.deinit(ia);
        var out: ArmOut = .{ .chunks = .{}, .converged = true };
        errdefer out.chunks.deinit(ia);

        var piece_insts: std.ArrayListUnmanaged(types.StackInstruction) = .empty;
        defer piece_insts.deinit(ia);
        var piece_locs: std.ArrayListUnmanaged(?types.SourceLocation) = .empty;
        defer piece_locs.deinit(ia);

        var prev: ?*Chunk = null;
        var it = in.head;
        while (true) {
            const c = it;
            if (c == null or c.?.frozen_end != null) {
                if (piece_insts.items.len > 0) {
                    try optimizePiece(ctx, &out, piece_insts.items, piece_locs.items, arm_label, bind_name);
                    piece_insts.clearRetainingCapacity();
                    piece_locs.clearRetainingCapacity();
                }
                const start = c orelse break;
                // Move the frozen span, start..frozen_end, from `in` to `out`.
                const end = start.frozen_end.?;
                it = end.next;
                if (prev) |p| p.next = end.next else in.head = end.next;
                if (in.tail == end) in.tail = prev;
                end.next = null;
                out.chunks.appendList(.{ .head = start, .tail = end });
                continue;
            }
            spliced_insts += c.?.insts.len;
            try piece_insts.appendSlice(ia, c.?.insts);
            try piece_locs.appendSlice(ia, c.?.locs);
            prev = c;
            it = c.?.next;
        }
        return out;
    }

    fn optimizePiece(
        ctx: *const LowerCtx,
        out: *ArmOut,
        insts: []const types.StackInstruction,
        locs: []const ?types.SourceLocation,
        arm_label: []const u8,
        bind_name: []const u8,
    ) LowerError!void {
        const ia = ctx.inst_allocator;
        // N-280: buffers on the freeing allocator, folded values on the arena.
        const opt = peephole.optimizeOpsAndLocsSplit(ia, ctx.allocator, insts, locs) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                std.log.warn(
                    "stack lowering: peephole failed on the {s}-arm of conditional '{s}': {s}",
                    .{ arm_label, bind_name, @errorName(err) },
                );
                return LowerError.UnsupportedOperation;
            },
        };
        if (!opt.converged) out.converged = false;
        if (opt.insts.len == 0) {
            ia.free(opt.insts);
            ia.free(opt.locs);
            return;
        }
        const c = ia.create(Chunk) catch |err| {
            ia.free(opt.insts);
            ia.free(opt.locs);
            return err;
        };
        c.* = .{ .insts = opt.insts, .locs = opt.locs };
        out.chunks.append(c);
    }

    fn cloneVoidMap(
        allocator: Allocator,
        src: std.StringHashMapUnmanaged(void),
    ) !std.StringHashMapUnmanaged(void) {
        var dst: std.StringHashMapUnmanaged(void) = .empty;
        try dst.ensureTotalCapacity(allocator, src.count());
        var it = src.iterator();
        while (it.next()) |entry| {
            dst.putAssumeCapacity(entry.key_ptr.*, {});
        }
        return dst;
    }

    /// Drop a value from arbitrary stack depth in the bilateral branch
    /// reconciliation phase of `lowerIf`. Mirrors the TS reference compiler's
    /// pre-IF reconciliation (`05-stack-lower.ts` ~line 1640), which emits
    /// `push(depth) + roll(depth=depth) + drop`. TS's peephole folds
    /// `push(1)+roll(depth=1) → swap` and `push(2)+roll(depth=2) → rot`, so
    /// the byte output at depth 2 is `rot+drop` (2 bytes) instead of
    /// `push(2)+roll+drop` (3 bytes). Zig's peephole cannot distinguish
    /// foldable from non-foldable rolls at the instruction-stream level
    /// (unlike Go/TS which retain a depth field on typed RollOp), so we
    /// emit the folded form directly here.
    fn removeBranchValueAtDepth(ctx: *LowerCtx, depth: usize) !void {
        if (depth == 0) {
            try ctx.emitOp(.op_drop);
            _ = ctx.stack.pop();
            return;
        }

        if (depth == 1) {
            // push(1)+roll(1)+drop → swap+drop, and Zig's peephole folds
            // swap+drop → nip (or directly here).
            try ctx.emitOp(.op_nip);
            try ctx.stack.removeAtDepth(ctx.allocator, 1);
            return;
        }

        if (depth == 2) {
            // push(2)+roll(2)+drop → rot+drop (TS peephole fold).
            try ctx.emitOp(.op_rot);
            try ctx.stack.removeAtDepth(ctx.allocator, 2);
            try ctx.stack.push(ctx.allocator, null);
            try ctx.emitOp(.op_drop);
            _ = ctx.stack.pop();
            return;
        }

        try ctx.emitPushInt(@intCast(depth));
        try ctx.stack.push(ctx.allocator, null);
        try ctx.emitOp(.op_roll);
        _ = ctx.stack.pop();
        const rolled = ctx.stack.peekAtDepth(depth);
        try ctx.stack.removeAtDepth(ctx.allocator, depth);
        try ctx.stack.push(ctx.allocator, rolled);
        try ctx.emitOp(.op_drop);
        _ = ctx.stack.pop();
    }

    /// Drop a stale property entry after an if-else expression that wrote the
    /// same property in both branches (and the N>=2 / if-without-else
    /// reconciles). Mirrors the TS reference compiler's post-ENDIF cleanup in
    /// `lowerIf`, which emits `push d + roll(depth=d) + drop` (depth 1 is
    /// OP_NIP there too). N-216: that roll used to carry depth `d + 1`, so
    /// TS's `push 2n + roll(depth=2) → rot` peephole rule never matched and
    /// this helper kept the literal `push 2 + OP_ROLL`; with the metadata
    /// corrected TS folds it, so depth 2 is emitted here as `rot + drop`.
    fn removeStalePropertyAtDepth(ctx: *LowerCtx, depth: usize) !void {
        if (depth == 0) {
            try ctx.emitOp(.op_drop);
            _ = ctx.stack.pop();
            return;
        }

        if (depth == 1) {
            try ctx.emitOp(.op_nip);
            try ctx.stack.removeAtDepth(ctx.allocator, 1);
            return;
        }

        if (depth == 2) {
            // push(2)+roll(2)+drop → rot+drop (TS peephole fold, N-216).
            try ctx.emitOp(.op_rot);
            const rolled2 = ctx.stack.peekAtDepth(2);
            try ctx.stack.removeAtDepth(ctx.allocator, 2);
            try ctx.stack.push(ctx.allocator, rolled2);
            try ctx.emitOp(.op_drop);
            _ = ctx.stack.pop();
            return;
        }

        try ctx.emitPushInt(@intCast(depth));
        try ctx.stack.push(ctx.allocator, null);
        try ctx.emitOp(.op_roll);
        _ = ctx.stack.pop();
        const rolled = ctx.stack.peekAtDepth(depth);
        try ctx.stack.removeAtDepth(ctx.allocator, depth);
        try ctx.stack.push(ctx.allocator, rolled);
        try ctx.emitOp(.op_drop);
        _ = ctx.stack.pop();
    }

    fn duplicateBranchValueAtDepth(ctx: *LowerCtx, depth: usize, name: ?[]const u8) !void {
        if (depth == 0) {
            try ctx.emitOp(.op_dup);
        } else if (depth == 1) {
            // Foldable pick: depth 1 → OP_OVER. Mirrors TS peephole
            // `push 1n + pick(depth=1) → over`.
            try ctx.emitOp(.op_over);
        } else {
            try ctx.emitPushInt(@intCast(depth));
            try ctx.stack.push(ctx.allocator, null);
            try ctx.emitOp(.op_pick);
            _ = ctx.stack.pop();
        }
        try ctx.stack.push(ctx.allocator, name);
        ctx.trackDepth();
    }

    // ========================================================================
    // bringToTop — THE critical function
    // ========================================================================

    fn bringToTop(self: *LowerCtx, name: []const u8, consume: bool) !void {
        const d = self.stack.findDepth(name) orelse {
            // F-0130 review: name the value, as the six peers do. The error
            // set carries no payload, so the name goes to the log.
            std.log.warn("stack lowering: value '{s}' not found on stack", .{name});
            return LowerError.VariableNotFound;
        };

        if (d == 0 and !consume) {
            try self.emitOp(.op_dup);
            try self.stack.push(self.allocator, name);
            self.trackDepth();
            return;
        }

        if (d == 0 and consume) {
            return;
        }

        if (consume) {
            switch (d) {
                1 => {
                    try self.emitOp(.op_swap);
                    // Swap the top two elements (last two in the array)
                    const len = self.stack.slots.items.len;
                    const top_idx = len - 1;
                    const next_idx = len - 2;
                    const old_top = self.stack.slots.items[top_idx];
                    const old_next = self.stack.slots.items[next_idx];
                    self.stack.slots.items[top_idx] = old_next;
                    self.stack.slots.items[next_idx] = old_top;
                },
                2 => {
                    try self.emitOp(.op_rot);
                    try self.stack.removeAtDepth(self.allocator, d);
                    try self.stack.push(self.allocator, name);
                },
                else => {
                    try self.emitPushInt(@intCast(d));
                    try self.stack.push(self.allocator, null);
                    try self.emitOp(.op_roll);
                    _ = self.stack.pop();
                    try self.stack.removeAtDepth(self.allocator, d);
                    try self.stack.push(self.allocator, name);
                },
            }
        } else {
            switch (d) {
                1 => {
                    try self.emitOp(.op_over);
                    try self.stack.push(self.allocator, name);
                },
                else => {
                    try self.emitPushInt(@intCast(d));
                    try self.stack.push(self.allocator, null);
                    try self.emitOp(.op_pick);
                    _ = self.stack.pop();
                    try self.stack.push(self.allocator, name);
                },
            }
        }
        self.trackDepth();
    }

    /// W3 / BoolBamboozle — enforce the `boolean` ABI domain on-chain.
    ///
    /// The source type `boolean` denotes {true, false}, but a witness item is
    /// arbitrary bytes. Nothing used to check the domain, and comparisons lower
    /// to OP_NUMEQUAL, so a raw spender pushing OP_2 matched neither
    /// `=== true` nor `=== false`: an exhaustive-looking two-arm split took
    /// NEITHER arm and every guard inside both arms was skipped.
    ///
    /// Emitted once per `boolean` parameter of a PUBLIC method, at the
    /// unlocking boundary, before any of the method body runs. Private helpers
    /// inherit the guarantee because their arguments come from an already-gated
    /// caller.
    ///
    ///     <copy of param>  OP_DUP OP_0 OP_EQUAL OP_SWAP OP_1 OP_EQUAL
    ///                      OP_BOOLOR OP_VERIFY
    ///
    /// OP_EQUAL (bytewise), not OP_NUMEQUAL: the ABI encoding is exactly the
    /// empty item or {0x01}, so non-minimal spellings of 0/1 are rejected too,
    /// and an over-long witness item fails cleanly instead of overflowing the
    /// script-number decoder.
    ///
    /// Deliberately NOT OP_0NOTEQUAL: canonicalising to truthiness would map 2
    /// onto true and silently run an arm the author never authorised for it.
    ///
    /// Net stack effect is zero.
    fn emitBooleanParamGate(self: *LowerCtx, name: []const u8) !void {
        const slot = self.renamed_params.get(name) orelse name;

        // Copy of the witness value on top; the original stays in its slot.
        try self.bringToTop(slot, false);

        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);

        try self.emitPushInt(0);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_equal);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null); // isFalse

        try self.emitOp(.op_swap);

        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_equal);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null); // isTrue

        try self.emitOp(.op_boolor);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_verify);
        _ = self.stack.pop();

        self.trackDepth();
    }

    /// #180 / #213 — enforce a fixed-width parameter's declared width on-chain.
    ///
    /// A public method's witness items are arbitrary bytes. A `Point` /
    /// `Sha256` / `Ripemd160` / ... parameter that the body splices into a
    /// script (`cat` into `addRawOutput`, a state write, the change output)
    /// could otherwise carry extra bytes, opcodes included. The
    /// compiler-injected `_changePKH` (Ripemd160) is such a parameter: without
    /// the gate a spender extended it so the covenant's change output
    /// serialised as the change output followed by an extra output of the
    /// spender's choosing (#213).
    ///
    /// Emitted at the unlocking boundary for each parameter
    /// `paramNeedsWidthGate` selects, in declaration order together with the
    /// boolean gate:
    ///
    ///     <copy of param>  OP_SIZE <width> OP_NUMEQUALVERIFY  OP_DROP
    ///
    /// Net stack effect is zero.
    fn emitFixedWidthParamGate(self: *LowerCtx, name: []const u8, t: types.RunarType) !void {
        const slot = self.renamed_params.get(name) orelse name;
        try self.bringToTop(slot, false);
        try self.emitFixedWidthCheck(t);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        self.trackDepth();
    }

    fn isLastUse(self: *const LowerCtx, name: []const u8) bool {
        if (self.last_uses.get(name)) |last_idx| {
            return self.current_idx >= last_idx;
        }
        return true;
    }

    fn bringToTopAuto(self: *LowerCtx, name: []const u8) !void {
        const consume = self.isLastUse(name);
        try self.bringToTop(name, consume);
    }

    /// Consume-vs-copy decision for one operand of a multi-operand ANF value.
    ///
    /// `operands` is the FULL operand-ref list of the value (including `name`
    /// itself). The load may consume (ROLL / move) the ref only when this
    /// binding is the ref's last use AND the ref occurs exactly once in the
    /// operand list. A ref read at more than one operand position of the same
    /// value must be copied (PICK / DUP) at EVERY position: a consume-mode
    /// bringToTop of a ref already on top of the stack is a no-op, so two
    /// consume-mode loads of the same ref would leave a single slot for an
    /// opcode that pops one item per operand (e.g. `t := x + x` underflowing
    /// OP_ADD), or silently pair the opcode with the wrong slot. The original
    /// then stays on the stack and the existing method epilogue cleans it up.
    /// Unreachable from the frontend (every operand gets a fresh temp);
    /// reachable via compile-ir hand-written ANF.
    fn operandConsume(self: *const LowerCtx, name: []const u8, operands: []const []const u8) bool {
        if (!self.isLastUse(name)) return false;
        var occurrences: usize = 0;
        for (operands) |o| {
            if (std.mem.eql(u8, o, name)) occurrences += 1;
        }
        return occurrences <= 1;
    }

    /// bringToTop with the repeated-operand-aware consume decision.
    fn bringToTopOperand(self: *LowerCtx, name: []const u8, operands: []const []const u8) !void {
        try self.bringToTop(name, self.operandConsume(name, operands));
    }

    /// Drain branch-private residue from below TOS at the end of a branch
    /// body, so both branches converge to a layout the parent stack model can
    /// faithfully describe before OP_ENDIF (issue #36).
    ///
    /// A slot is residue when its name is NOT in `pre_if_names` (the snapshot
    /// of the parent's named slots taken before the branch ran). This catches
    /// both anonymous slots (null-named, pushed by intrinsics like substr's
    /// OP_SPLIT residue) and named branch-local bindings that lingered past
    /// their last-use (e.g. dead-code load_const intermediates the optimizer
    /// didn't fold). Slots whose name was already in `pre_if_names` are kept.
    /// Process deepest-first so removing a deeper slot doesn't shift a
    /// shallower slot's depth-from-top.
    fn drainBranchPrivateResidue(self: *LowerCtx, pre_if_names: *const std.StringHashMapUnmanaged(void)) !void {
        var drain_depths: std.ArrayListUnmanaged(usize) = .empty;
        defer drain_depths.deinit(self.allocator);
        var d: usize = 1;
        while (d < self.stack.depth()) : (d += 1) {
            const slot = self.stack.peekAtDepth(d);
            if (slot) |name| {
                if (!pre_if_names.contains(name)) {
                    try drain_depths.append(self.allocator, d);
                }
            } else {
                try drain_depths.append(self.allocator, d);
            }
        }
        if (drain_depths.items.len == 0) return;
        if (self.slots_read_by_position) {
            for (drain_depths.items) |at| {
                if (!self.isSpanOutput(self.stack.peekAtDepth(at) orelse continue)) continue;
                std.log.warn(arm_output_message, .{});
                return LowerError.UnsupportedOperation;
            }
        }
        std.mem.sort(usize, drain_depths.items, {}, std.sort.desc(usize));
        for (drain_depths.items) |depth| {
            try removeBranchValueAtDepth(self, depth);
        }
    }

    /// The call or `if` `b` has just been lowered as a statement: refuse it when it
    /// left a value on top that nothing reads (a returned value that is not used, or
    /// the last local of a helper or an arm; ANF cannot tell the two apart). An `asm()`
    /// span would pop it as an operand. An output of a span is meant to stay.
    fn refuseUnreadResult(self: *const LowerCtx, b: types.ANFBinding) LowerError!void {
        if (!self.slots_read_by_position) return;
        switch (b.value) {
            .method_call, .@"if" => {},
            else => return,
        }
        const top = self.stack.peekAtDepth(0) orelse return;
        if (!std.mem.eql(u8, top, b.name) or self.last_uses.contains(b.name)) return;
        if (self.leavesSpanOutput()) return;
        std.log.warn("stack lowering: nothing reads the value that a call or an `if` leaves here, and an asm() span in this method " ++
            "pops its operands by position, so it could pop that value. To pass it to the span, assign it: " ++
            "`const v = this.f(x);`. If not, remove the local that the called method or the arm ends with.", .{});
        return LowerError.UnsupportedOperation;
    }

    /// F-0130: a loop body in the arm of an `if` that declares results has just
    /// bound `name`. When `name` is an enclosing name that is not one of those
    /// results, drop the slots it supersedes, so the arm goes on holding the
    /// name exactly as often as the parent does, the new value on top.
    ///
    /// An arm rebinds such a name in place when the rebinding consumes the old
    /// slot. A loop body often cannot: a local it rebinds and reads back
    /// (`acc += 1n; b = acc;`) is loop-carried, so the old slot is COPIED, and
    /// a plain assignment (`x = i;`) never reads the old slot at all. The arm
    /// then held the name once more than the parent, the live value on top of
    /// the stale one. `inheritedSlots` matches a name's DEEPEST occurrences to
    /// the parent, so the trim to the declared results kept the stale slot and
    /// dropped the live one, and everything after the `if` read the pre-`if`
    /// value: a script that accepts what the source rejects, byte-identical in
    /// all seven tiers.
    ///
    /// Done here, at the rebinding, because this is the one place the new slot
    /// is known to BE that name's new value: a block-scoped shadow has its own
    /// ANF name (`x@1`), and an inlined helper's parameters and locals, which
    /// can share a caller's name, are lowered with `declared_arm` cleared (and
    /// an `if` inside the helper never sets it, see `in_inlined_helper`).
    /// Dropping the extra same-named slots at the end of the arm instead
    /// cannot tell a rebinding from such a helper leftover.
    ///
    /// Emits nothing outside such an arm, for a result, or for a name the arm
    /// still holds no more often than the parent.
    fn dropRebindPredecessors(self: *LowerCtx, name: []const u8) !void {
        const arm = self.declared_arm orelse return;
        for (arm.results) |r| {
            if (std.mem.eql(u8, r, name)) return;
        }
        const held = arm.parent_counts.get(name) orelse 0;
        if (held == 0) return;
        try self.dropSupersededSlots(name, held);
    }

    /// `name` has just been bound, on top of the stack: drop the slots under it
    /// that carry the same name, shallowest first, until `held` are left. Emits
    /// nothing when `name` is not on top.
    fn dropSupersededSlots(self: *LowerCtx, name: []const u8, held: usize) !void {
        if (self.stack.depth() == 0) return;
        const top = self.stack.peekAtDepth(0) orelse return;
        if (!std.mem.eql(u8, top, name)) return;
        while (true) {
            var count: usize = 0;
            var predecessor: usize = 0;
            var d: usize = 0;
            while (d < self.stack.depth()) : (d += 1) {
                const slot = self.stack.peekAtDepth(d) orelse continue;
                if (!std.mem.eql(u8, slot, name)) continue;
                count += 1;
                if (count == 2) predecessor = d;
            }
            if (count <= held) return;
            try removeBranchValueAtDepth(self, predecessor);
        }
    }

    /// The slots this arm inherited from the parent, as arm stack indices
    /// (bottom = 0) in the arm's current order. A slot is matched to the parent
    /// by name and multiplicity: for each name, the deepest
    /// `min(parent count, arm count)` occurrences. Everything else the arm
    /// holds (its results, a rebound local's new value) is not inherited.
    fn inheritedSlots(self: *const LowerCtx, parent: *const StackMap) !std.ArrayListUnmanaged(usize) {
        const a = self.allocator;
        var parent_counts = try parent.nameCounts(a);
        defer parent_counts.deinit(a);
        var seen: std.StringHashMapUnmanaged(usize) = .empty;
        defer seen.deinit(a);
        var inherited: std.ArrayListUnmanaged(usize) = .empty;
        errdefer inherited.deinit(a);
        for (self.stack.slots.items, 0..) |slot, i| {
            const name = slot orelse continue;
            const gop = try seen.getOrPut(a, name);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            const k = gop.value_ptr.*;
            gop.value_ptr.* += 1;
            if (k < (parent_counts.get(name) orelse 0)) try inherited.append(a, i);
        }
        return inherited;
    }

    /// The parent's order for the slots this arm inherited: the parent's named
    /// slots, bottom first, keeping for each name only its deepest occurrences,
    /// as many as the arm inherited. Phase 2 drops the SHALLOWEST occurrence of
    /// a name a sibling consumed, and the post-ENDIF reconcile removes the
    /// parent's shallowest occurrence, so this is exactly the order the parent
    /// goes on modelling after OP_ENDIF.
    fn parentOrder(self: *const LowerCtx, parent: *const StackMap) !std.ArrayListUnmanaged([]const u8) {
        const a = self.allocator;
        var inherited = try self.inheritedSlots(parent);
        defer inherited.deinit(a);
        var want: std.StringHashMapUnmanaged(usize) = .empty;
        defer want.deinit(a);
        for (inherited.items) |i| {
            const gop = try want.getOrPut(a, self.stack.slots.items[i].?);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += 1;
        }
        var order: std.ArrayListUnmanaged([]const u8) = .empty;
        errdefer order.deinit(a);
        for (parent.slots.items) |slot| {
            const name = slot orelse continue;
            const left = want.getPtr(name) orelse continue;
            if (left.* == 0) continue;
            try order.append(a, name);
            left.* -= 1;
        }
        return order;
    }

    /// The arm slots to roll to the top, in turn, so that the inherited slots
    /// stand in `order` (names, bottom first) with everything else above them
    /// in its current order. The longest run at the bottom already in place
    /// stays. Same-named slots keep their relative order, so a name held twice
    /// keeps its dead-below-live layout.
    fn alignmentRolls(self: *const LowerCtx, parent: *const StackMap, order: []const []const u8) !std.ArrayListUnmanaged(usize) {
        const a = self.allocator;
        var inherited = try self.inheritedSlots(parent);
        defer inherited.deinit(a);
        var target: std.ArrayListUnmanaged(usize) = .empty;
        defer target.deinit(a);
        var taken: std.StringHashMapUnmanaged(usize) = .empty;
        defer taken.deinit(a);
        for (order) |name| {
            const gop = try taken.getOrPut(a, name);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            const k = gop.value_ptr.*;
            gop.value_ptr.* += 1;
            var c: usize = 0;
            for (inherited.items) |i| {
                if (!std.mem.eql(u8, self.stack.slots.items[i].?, name)) continue;
                if (c == k) {
                    try target.append(a, i);
                    break;
                }
                c += 1;
            }
        }
        const in_set = try a.alloc(bool, self.stack.slots.items.len);
        defer a.free(in_set);
        @memset(in_set, false);
        for (inherited.items) |i| in_set[i] = true;
        for (0..self.stack.slots.items.len) |i| {
            if (!in_set[i]) try target.append(a, i);
        }
        // Slots never rolled keep their relative order and sink to the bottom,
        // so the longest increasing prefix of `target` stays and the rest is
        // rolled.
        var keep: usize = 0;
        while (keep < target.items.len and (keep == 0 or target.items[keep] > target.items[keep - 1])) : (keep += 1) {}
        var rolls: std.ArrayListUnmanaged(usize) = .empty;
        errdefer rolls.deinit(a);
        try rolls.appendSlice(a, target.items[keep..]);
        return rolls;
    }

    /// Replay `rolls` (arm indices, in turn) over a stack of `depth` slots and
    /// return the depth each one rolls from.
    fn rollSequence(a: Allocator, depth: usize, rolls: []const usize) !std.ArrayListUnmanaged(usize) {
        var current: std.ArrayListUnmanaged(usize) = .empty;
        defer current.deinit(a);
        for (0..depth) |i| try current.append(a, i);
        var depths: std.ArrayListUnmanaged(usize) = .empty;
        errdefer depths.deinit(a);
        for (rolls) |index| {
            const pos = std.mem.indexOfScalar(usize, current.items, index).?;
            try depths.append(a, current.items.len - 1 - pos);
            _ = current.orderedRemove(pos);
            try current.append(a, index);
        }
        return depths;
    }

    /// Put this arm's inherited slots in `order` (issue #178): see
    /// `alignmentRolls`. Emits nothing when they already are.
    fn alignInheritedLayout(self: *LowerCtx, parent: *const StackMap, order: []const []const u8) !void {
        const a = self.allocator;
        var rolls = try self.alignmentRolls(parent, order);
        defer rolls.deinit(a);
        var depths = try rollSequence(a, self.stack.slots.items.len, rolls.items);
        defer depths.deinit(a);
        for (depths.items) |d| {
            switch (d) {
                0 => {},
                1 => {
                    try self.emitOp(.op_swap);
                    const items = self.stack.slots.items;
                    std.mem.swap(?[]const u8, &items[items.len - 1], &items[items.len - 2]);
                },
                2 => {
                    try self.emitOp(.op_rot);
                    const name = self.stack.peekAtDepth(2);
                    try self.stack.removeAtDepth(a, 2);
                    try self.stack.push(a, name);
                },
                else => {
                    try self.emitPushInt(@intCast(d));
                    try self.stack.push(a, null);
                    try self.emitOp(.op_roll);
                    _ = self.stack.pop();
                    const name = self.stack.peekAtDepth(d);
                    try self.stack.removeAtDepth(a, d);
                    try self.stack.push(a, name);
                },
            }
        }
        try self.stack.rebuildNameIndex(a);
    }

    // ========================================================================
    // Last-use analysis
    // ========================================================================

    /// The name an `@ref:<name>` load_const reads.
    fn refTarget(value: types.ANFValue) ?[]const u8 {
        if (value != .load_const or value.load_const.value != .string) return null;
        const s = value.load_const.value.string;
        return if (std.mem.startsWith(u8, s, "@ref:")) s[5..] else null;
    }

    /// `computeLastUses` seeded with the array_literal metadata of an
    /// ENCLOSING scope (F-081): an if-arm or loop body can consume an array
    /// declared before it, and its own bindings do not contain that
    /// array_literal. Without the seed an element reached only through the
    /// outer array had no last-use here and was consumed at its first read.
    fn computeLastUsesWithArrays(
        self: *LowerCtx,
        bindings: []const types.ANFBinding,
        inherited_arrays: ?*const std.StringHashMapUnmanaged([]const []const u8),
    ) !void {
        self.last_uses.clearRetainingCapacity();
        // Pre-scan: map each array_literal binding to its element refs. Used
        // to propagate last-use across the array indirection (the array
        // binding is pure metadata in lowerArrayLiteral — its elements must
        // remain live until the array's consumer, not until the array_literal
        // binding itself). Stored on the lowering context for scanValueForRefs.
        var array_elems = std.StringHashMapUnmanaged([]const []const u8){};
        defer array_elems.deinit(self.allocator);
        if (inherited_arrays) |inh| {
            var it = inh.iterator();
            while (it.next()) |entry| {
                try array_elems.put(self.allocator, entry.key_ptr.*, entry.value_ptr.*);
            }
        }
        // Followed in binding order: a name bound to a second array keeps the
        // first one's elements alive for the reads before that.
        for (bindings, 0..) |binding, idx| {
            // array_literal is metadata-only — do NOT advance its elements'
            // last-use to here; defer to the array's consumer.
            if (binding.value == .array_literal) {
                try array_elems.put(self.allocator, binding.name, binding.value.array_literal.elements);
                continue;
            }
            // F-081: `const sigs = [a, b]` lowers to `t = array_literal` plus
            // the alias `sigs = @ref:t`, and checkMultiSig reads the ALIAS.
            // Without following it the elements got no last-use at all and were
            // consumed at the first checkMultiSig, so a second read failed.
            if (refTarget(binding.value)) |target| {
                if (array_elems.get(target)) |elems| try array_elems.put(self.allocator, binding.name, elems);
            }
            try self.scanValueForRefs(binding.value, idx, &array_elems);
        }
    }

    fn putLastUseExpanding(
        self: *LowerCtx,
        name: []const u8,
        idx: usize,
        array_elems: *const std.StringHashMapUnmanaged([]const []const u8),
    ) Allocator.Error!void {
        try self.last_uses.put(self.allocator, name, idx);
        if (array_elems.get(name)) |elems| {
            for (elems) |e| {
                try self.last_uses.put(self.allocator, e, idx);
            }
        }
    }

    fn scanValueForRefs(
        self: *LowerCtx,
        value: types.ANFValue,
        idx: usize,
        array_elems: *const std.StringHashMapUnmanaged([]const []const u8),
    ) Allocator.Error!void {
        switch (value) {
            .load_param => |lp| {
                try self.putLastUseExpanding(lp.name, idx, array_elems);
            },
            .load_prop, .get_state_script => {},
            .load_const => |lc| {
                switch (lc.value) {
                    .string => |s| {
                        if (std.mem.startsWith(u8, s, "@ref:")) {
                            try self.putLastUseExpanding(s[5..], idx, array_elems);
                        }
                    },
                    else => {},
                }
            },
            .bin_op => |bop| {
                try self.putLastUseExpanding(bop.left, idx, array_elems);
                try self.putLastUseExpanding(bop.right, idx, array_elems);
            },
            .unary_op => |uop| {
                try self.putLastUseExpanding(uop.operand, idx, array_elems);
            },
            .call => |c| {
                for (c.args) |arg| {
                    try self.putLastUseExpanding(arg, idx, array_elems);
                }
            },
            .method_call => |mc| {
                if (mc.object.len > 0) {
                    try self.putLastUseExpanding(mc.object, idx, array_elems);
                }
                for (mc.args) |arg| {
                    try self.putLastUseExpanding(arg, idx, array_elems);
                }
            },
            .@"if" => |ie| {
                try self.putLastUseExpanding(ie.cond, idx, array_elems);
                for (ie.then) |binding| {
                    try self.scanValueForRefs(binding.value, idx, array_elems);
                }
                for (ie.@"else") |binding| {
                    try self.scanValueForRefs(binding.value, idx, array_elems);
                }
            },
            .loop => |lp| {
                for (lp.body) |binding| {
                    try self.scanValueForRefs(binding.value, idx, array_elems);
                }
            },
            .assert => |a| {
                try self.putLastUseExpanding(a.value, idx, array_elems);
            },
            .update_prop => |up| {
                try self.putLastUseExpanding(up.value, idx, array_elems);
            },
            .check_preimage => |cp| {
                try self.putLastUseExpanding(cp.preimage, idx, array_elems);
            },
            .deserialize_state => |ds| {
                try self.putLastUseExpanding(ds.preimage, idx, array_elems);
            },
            .add_output => |ao| {
                if (ao.satoshis.len > 0) {
                    try self.putLastUseExpanding(ao.satoshis, idx, array_elems);
                }
                if (ao.preimage.len > 0) {
                    try self.putLastUseExpanding(ao.preimage, idx, array_elems);
                }
                for (ao.state_values) |sv| {
                    if (sv.len > 0) {
                        try self.putLastUseExpanding(sv, idx, array_elems);
                    }
                }
                for (ao.state_refs) |sr| {
                    if (sr.len > 0) {
                        try self.putLastUseExpanding(sr, idx, array_elems);
                    }
                }
            },
            .add_raw_output => |aro| {
                if (aro.satoshis.len > 0) {
                    try self.putLastUseExpanding(aro.satoshis, idx, array_elems);
                }
                if (aro.script_bytes.len > 0) {
                    try self.putLastUseExpanding(aro.script_bytes, idx, array_elems);
                }
            },
            .add_data_output => |ado| {
                if (ado.satoshis.len > 0) {
                    try self.putLastUseExpanding(ado.satoshis, idx, array_elems);
                }
                if (ado.script_bytes.len > 0) {
                    try self.putLastUseExpanding(ado.script_bytes, idx, array_elems);
                }
            },
            .array_literal => |al| {
                // Only a literal nested in an arm or a loop body gets here
                // (computeLastUses skips the ones of its own sequence). Its
                // consumer is in that block too, but reads it through a name
                // this scope does not know, so the block needs the elements.
                for (al.elements) |e| try self.putLastUseExpanding(e, idx, array_elems);
            },
            .raw_script => {
                // Opaque byte span — no SSA operand refs. Stack effect is
                // declared via in_arity / out_arity and consumed by
                // lowerRawScript directly.
            },
        }
    }

    // ========================================================================
    // Lower a binding sequence
    // ========================================================================

    /// Lower `bindings` in this context. N-264: iteratively — see `LowerTask`.
    fn lowerBindings(self: *LowerCtx, bindings: []const types.ANFBinding, terminal_assert: bool) LowerError!void {
        const root: LowerTask = .{ .bindings = try BindingsTask.start(self, bindings, terminal_assert, null) };
        try runLowerTasks(self.allocator, root);
    }

    fn hasLocalBinding(self: *const LowerCtx, name: []const u8) bool {
        return self.local_bindings.contains(name);
    }

    fn isForceCopyBinding(self: *const LowerCtx, name: []const u8) bool {
        return self.force_copy_bindings.contains(name);
    }

    /// Lowers `binding`; for a binding that lowers a nested body (an inlined
    /// private call, an if, a loop) returns the task that does so instead, for
    /// the caller to run (N-264). Otherwise returns null.
    fn lowerBindingTask(self: *LowerCtx, binding: types.ANFBinding) LowerError!?LowerTask {
        const binds_array = binding.value == .array_literal or
            (if (refTarget(binding.value)) |target| self.array_elements.contains(target) else false);
        try self.forgetArrays(binding.name, binds_array);
        switch (binding.value) {
            .add_output => |ao| try self.lowerAddOutput(binding.name, ao),
            .add_raw_output => |aro| try self.lowerAddRawOutput(binding.name, aro),
            .add_data_output => |ado| {
                // Wire shape identical to add_raw_output; the ordering into
                // the continuation hash is handled during ANF lowering.
                try self.lowerAddRawOutput(binding.name, .{ .satoshis = ado.satoshis, .script_bytes = ado.script_bytes });
            },
            .get_state_script => try self.lowerGetStateScript(binding.name),
            .load_param => |lp| try self.lowerLoadParam(binding.name, lp.name),
            .load_prop => |lp| try self.lowerPropertyRead(binding.name, lp.name),
            .load_const => |lc| try self.lowerLoadConst(binding.name, lc.value),
            .unary_op => |uop| try self.lowerUnaryOp(binding.name, uop),
            .bin_op => |bop| {
                const legacy_op = types.BinOperator.fromTsString(bop.op) orelse return LowerError.UnsupportedOperation;
                try self.lowerBinaryOp(binding.name, .{ .op = legacy_op, .left = bop.left, .right = bop.right, .result_type = bop.result_type });
            },
            .call => |c| try self.lowerBuiltinCall(binding.name, .{ .name = c.func, .args = c.args }),
            .method_call => |mc| return try self.lowerMethodCallTask(binding.name, mc),
            .@"if" => |ie| return try self.startIfTask(binding.name, .{ .condition = ie.cond, .then_bindings = ie.then, .else_bindings = if (ie.@"else".len > 0) ie.@"else" else null, .results = ie.results }, false),
            // Issue #121: carry start/step so the unroll pushes
            // `start + n*step` on iteration `n`.
            .loop => |lp| return try self.startLoopTask(binding.name, .{ .var_name = lp.iter_var, .start = lp.start, .step = lp.step, .count = lp.count, .body_bindings = lp.body }),
            .assert => |a| try self.lowerAssertOp(binding.name, .{ .condition = a.value }, false),
            .update_prop => |up| try self.lowerPropertyWrite(binding.name, .{ .name = up.name, .value_ref = up.value }),
            .check_preimage => |cp| try self.lowerCheckPreimage(binding.name, &.{cp.preimage}, cp.sighash_flag, cp.binding_variant_all),
            .deserialize_state => |ds| try self.lowerDeserializeState(binding.name, &.{ds.preimage}),
            .array_literal => |al| try self.lowerArrayLiteral(binding.name, al.elements),
            .raw_script => |rs| try self.lowerRawScript(binding.name, rs.bytes, rs.in_arity, rs.out_arity),
        }
        return null;
    }

    /// Lower a raw_script ANF node to a single opaque raw_bytes
    /// StackInstruction. The bytes pass through verbatim — the emit pass
    /// writes them as-is, and the peephole optimizer must not bridge across
    /// them. Stack-tracker bookkeeping consumes in_arity items and pushes
    /// out_arity items named after the binding so downstream PICK/ROLL/DROP
    /// refer to the correct logical slot.
    fn lowerRawScript(self: *LowerCtx, bind_name: []const u8, bytes_hex: []const u8, in_arity: i32, out_arity: i32) !void {
        if (in_arity < 0 or out_arity < 0) return LowerError.UnsupportedOperation;
        const in_n: usize = @intCast(in_arity);
        const out_n: usize = @intCast(out_arity);
        if (self.stack.depth() < in_n) return LowerError.UnsupportedOperation;

        if (bytes_hex.len % 2 != 0) return LowerError.UnsupportedOperation;
        const decoded = try self.allocator.alloc(u8, bytes_hex.len / 2);
        _ = std.fmt.hexToBytes(decoded, bytes_hex) catch {
            self.allocator.free(decoded);
            return LowerError.UnsupportedOperation;
        };
        // Track the buffer so it gets freed when the program is deinit'd.
        try self.owned_push_data.append(self.allocator, decoded);

        try self.emit(.{ .raw_bytes = .{ .bytes = decoded, .in_arity = in_arity, .out_arity = out_arity } });

        var i: usize = 0;
        while (i < in_n) : (i += 1) try self.noteSpanPop(self.stack.pop());

        if (out_n == 1) {
            try self.stack.push(self.allocator, bind_name);
            try self.span_outputs.put(self.allocator, bind_name, {});
        } else {
            var j: usize = 0;
            while (j < out_n) : (j += 1) {
                const slot = try std.fmt.allocPrint(self.allocator, "{s}#{d}", .{ bind_name, j });
                // The slot name is owned by the program lifetime alongside other
                // allocations — track via owned_push_data ([]u8) cast to []const u8
                // via append on slots list (StackMap stores []const u8 references).
                try self.owned_push_data.append(self.allocator, slot);
                try self.stack.push(self.allocator, slot);
                try self.span_outputs.put(self.allocator, slot, {});
            }
        }
        self.trackDepth();
    }

    /// Metadata-only. Array literals in Rúnar today only feed into
    /// `checkMultiSig`. Pre-laying the elements onto the runtime stack here
    /// would desync the stack-map from the runtime stack (the map can only
    /// model one slot per binding, but an array binding spans N runtime
    /// slots). `lowerCheckMultiSig` pulls each element to TOS at the use site.
    /// Mirrors TS `lowerArrayLiteral` in `05-stack-lower.ts`.
    /// F-081: copy the enclosing context's array_literal metadata into this
    /// (branch) context. The element slices are duplicated because `deinit`
    /// frees each one.
    fn inheritArrays(self: *LowerCtx, parent: *const LowerCtx) !void {
        var it = parent.array_elements.iterator();
        while (it.next()) |entry| {
            const copy = try self.allocator.dupe([]const u8, entry.value_ptr.*);
            try self.array_elements.put(self.allocator, entry.key_ptr.*, copy);
        }
        var it_len = parent.array_lengths.iterator();
        while (it_len.next()) |entry| {
            try self.array_lengths.put(self.allocator, entry.key_ptr.*, entry.value_ptr.*);
        }
    }

    fn lowerArrayLiteral(self: *LowerCtx, bind_name: []const u8, elements: []const []const u8) !void {
        try self.array_lengths.put(self.allocator, bind_name, elements.len);
        // Duplicate the slice so it survives even if the source ANF buffer
        // is freed (it's owned by the program, but defensive copying keeps
        // the lifetime contract local).
        const copy = try self.allocator.alloc([]const u8, elements.len);
        @memcpy(copy, elements);
        try self.setArrayElements(bind_name, copy);
    }

    /// Record `elems` (owned by this context from here on) as the elements of
    /// `name`.
    fn setArrayElements(self: *LowerCtx, name: []const u8, elems: []const []const u8) !void {
        if (try self.array_elements.fetchPut(self.allocator, name, elems)) |old| {
            try self.retired_elements.append(self.allocator, old.value);
        }
    }

    /// `name` is bound again, here or in an arm of a conditional that just
    /// ended: an array holding it as an element now names the wrong value, and
    /// an array called `name` is gone unless this binding replaces it
    /// (`binds_array`). Pass 4 never leaves such an array to be read; if one is,
    /// the read is refused.
    fn forgetArrays(self: *LowerCtx, name: []const u8, binds_array: bool) !void {
        var gone: std.ArrayListUnmanaged([]const u8) = .empty;
        defer gone.deinit(self.allocator);
        var it = self.array_elements.iterator();
        while (it.next()) |entry| {
            const same = !binds_array and std.mem.eql(u8, entry.key_ptr.*, name);
            const holds = for (entry.value_ptr.*) |e| {
                if (std.mem.eql(u8, e, name)) break true;
            } else false;
            if (same or holds) try gone.append(self.allocator, entry.key_ptr.*);
        }
        for (gone.items) |array| {
            try self.retired_elements.append(self.allocator, self.array_elements.fetchRemove(array).?.value);
            _ = self.array_lengths.remove(array);
        }
    }

    /// `forgetArrays` for every name an arm of a conditional that just ended
    /// binds.
    fn forgetArmArrays(self: *LowerCtx, arm: []const types.ANFBinding) !void {
        if (self.array_elements.count() == 0) return;
        var names: std.StringHashMapUnmanaged(void) = .empty;
        defer names.deinit(self.allocator);
        try collectDeepBindingNames(self.allocator, arm, &names);
        var it = names.keyIterator();
        while (it.next()) |name| try self.forgetArrays(name.*, false);
    }

    // ========================================================================
    // Individual value kind lowering
    // ========================================================================

    fn lowerLoadParam(self: *LowerCtx, bind_name: []const u8, param_name: []const u8) !void {
        // The parameter is already on the stack under its original name — or, for
        // a param that shadows a mutable property, under a reserved renamed slot
        // (issue #130) so it is not confused with the deserialized property slot.
        const slot_name = self.renamed_params.get(param_name) orelse param_name;
        if (self.stack.findDepth(slot_name) != null) {
            const consume = self.isLastUse(param_name);
            try self.bringToTop(slot_name, consume);
            try self.stack.renameAtDepth(self.allocator, 0, bind_name);
            return;
        }

        // Parameter no longer on the stack — a compiler invariant violation
        // (historically caused by unrolled loops consuming outer refs; see
        // lowerForLoop). Silently emitting OP_0 here produced scripts that
        // compiled, passed the env-based interpreter, and then failed on
        // chain — fail loudly instead.
        const slots_str = self.stack.debugSlots(self.allocator) catch null;
        defer if (slots_str) |s| self.allocator.free(s);
        std.log.warn(
            "stack lowering: method parameter '{s}' is not on the stack at a " ++
                "post-consumption reference (stack: [{s}]). Refusing to emit a " ++
                "silent OP_0 placeholder.",
            .{ param_name, slots_str orelse "<unavailable>" },
        );
        return LowerError.SilentOpZeroRefused;
    }

    /// Returns the inlining task for a private-method call (N-264), else null.
    fn lowerMethodCallTask(self: *LowerCtx, bind_name: []const u8, mc: types.ANFMethodCall) LowerError!?LowerTask {
        if (findPrivateMethod(self.program.methods, mc.method)) |method| {
            if (self.stack.findDepth(mc.object) != null) {
                try self.bringToTop(mc.object, true);
                try self.emitOp(.op_drop);
                _ = self.stack.pop();
            }
            return try self.startInlineTask(bind_name, method, mc.args);
        }

        // F-0173: a method_call that names no private method used to fall
        // through to the builtin of that name, as if it were a `call`,
        // skipping every IR rule keyed on kind `call`. The source path reaches
        // it too (`this.<publicName>(...)`), so it is refused here, not only
        // in the IR gate (ir/json.zig assertMethodCallTargets).
        // `getStateScript` is not exempt: the frontend lowers
        // `this.getStateScript()` to the `get_state_script` kind.
        setMethodCallTargetDiag(mc.method);
        return LowerError.MethodCallTarget;
    }

    /// `inlineMethodCall` up to its body (N-264): binds the arguments and
    /// returns the task that lowers the body in THIS context, then renames the
    /// result and restores the caller's hidden names (`inlineMethodCallTail`).
    fn startInlineTask(self: *LowerCtx, bind_name: []const u8, method: types.ANFMethod, args: []const []const u8) LowerError!LowerTask {
        if (containsOutputIntrinsic(method.body)) return LowerError.IROutputDelegation;

        const t = try self.allocator.create(InlineTask);
        t.* = .{ .ctx = self, .bind_name = bind_name, .method = method };
        errdefer t.destroy();

        // N-111: arity is checked HERE, for the same reason lowerCheckMultiSig
        // checks its own -- checking in the lowerer rather than the typechecker also
        // covers the `--ir` input path, which never runs a typecheck.
        //
        // The binding loop below skips every argument past the last parameter. Skipped
        // is not the same as ignored: a surplus argument never reaches
        // operandConsume/bringToTop, so a ref that would otherwise have been CONSUMED
        // at this call site stays live on the stack and every later depth shifts under
        // it. The emitted script changes, with no diagnostic.
        //
        // Measured on the checked-in `multi-method` golden, whose `computeThreshold`
        // takes two parameters:
        //
        //   args ["t0","t1"]        76009c637552958b5aa06900ac67519d00ac68
        //   args ["t0","t1","t0"]   76009c637552787c958b5aa0697c00ac7767519d00ac68
        //
        // All seven tiers agreed on BOTH, which is why no parity gate saw it -- the
        // tiers were identical and identically wrong. A surplus ref naming a binding
        // that does not exist at all (`tZZZ`) was likewise accepted silently.
        //
        // Only the surplus side is checked. Too FEW arguments already fails, naming
        // the unbound parameter ("method parameter 'b' is not on the stack at a
        // post-consumption reference"); that path works and is pinned by existing
        // tests.
        if (args.len > method.params.len) return LowerError.MethodCallArityMismatch;

        // X-0004: each bound argument waits under a placeholder until every
        // argument is on top, so a later argument that names a caller slot
        // (`h(a, i)` with the caller's `i`) can never resolve to an earlier
        // parameter of the same name. The placeholders are owned by
        // `owned_push_data`.
        for (args, 0..) |arg, idx| {
            if (idx >= method.params.len) break;
            const param_name = method.params[idx].name;
            const consume = self.operandConsume(arg, args);
            try self.bringToTop(arg, consume);
            _ = self.stack.pop();
            const placeholder = try std.fmt.allocPrint(self.allocator, "{s}#@arg", .{param_name});
            try self.owned_push_data.append(self.allocator, placeholder);
            try self.stack.push(self.allocator, placeholder);
            self.trackDepth();
        }
        const bound = @min(args.len, method.params.len);
        for (0..bound) |idx| {
            try self.stack.renameAtDepth(self.allocator, bound - 1 - idx, method.params[idx].name);
        }

        // X-0004 / X-0005: the caller's slots that carry one of the helper's
        // own names are out of the helper's sight while its body is lowered.
        try self.hideCallerSlots(t, @min(args.len, method.params.len));
        if (self.slots_read_by_position) {
            const slots = self.stack.slots.items;
            t.caller_slots = try self.allocator.dupe(?[]const u8, slots[0 .. slots.len - bound]);
        }

        // last_uses is restored after the body, like `prev_local_bindings`: in
        // TS `lastUses` is a local variable inside each `lowerBindings` call, so
        // the caller's analysis survives.
        // A caller-scope slot the helper reads and the caller reads again after
        // this call must survive the helper's body: protect it exactly as
        // lowerIf protects a parent-scope ref still needed after the `if`. One
        // whose last caller use IS this call may be consumed by the helper's
        // own last read.
        t.prev_protected = self.outer_protected_refs;
        if (self.outer_protected_refs) |prev| {
            var pit = prev.iterator();
            while (pit.next()) |e| try t.protected.put(self.allocator, e.key_ptr.*, {});
        }
        const reads = try self.helperReads(method);
        var rit = reads.iterator();
        while (rit.next()) |e| {
            const n = e.key_ptr.*;
            const later = if (self.last_uses.get(n)) |last| last > self.current_idx else false;
            if (later and self.stack.findDepth(n) != null) try t.protected.put(self.allocator, n, {});
        }
        // An enclosing `if` protects names of its own scope. A parameter or local
        // of the helper that shares one gives up its slot at its last read as
        // always; kept, it would be an operand of the next `asm()` span.
        if (self.slots_read_by_position) {
            var oit = t.own_names.keyIterator();
            while (oit.next()) |n| _ = t.protected.remove(n.*);
        }
        t.has_protected = t.protected.count() > 0 or self.slots_read_by_position;

        t.saved = .{
            .last_uses = self.last_uses,
            .force_copy_bindings = self.force_copy_bindings,
            .copy_ref_aliases = self.copy_ref_aliases,
        };

        self.last_uses = .empty;
        self.force_copy_bindings = .empty;
        self.copy_ref_aliases = false;
        return .{ .inline_call = t };
    }

    /// An `asm()` span popped the slot `name`.
    fn noteSpanPop(self: *LowerCtx, name: ?[]const u8) LowerError!void {
        var origin = name;
        if (name) |n| {
            if (self.slot_origins) |origins| {
                if (origins.get(n)) |o| origin = o orelse return;
            }
        }
        try self.span_pops.append(self.allocator, origin);
    }

    /// An arm of an `if` in a method whose slots are read by position: the slots
    /// of the enclosing scope (`parent`) that its `asm()` spans popped, sorted
    /// into `pops`, and how many span outputs it leaves.
    fn armSpanEffect(
        self: *const LowerCtx,
        parent: *const StackMap,
        pops: *std.ArrayListUnmanaged([]const u8),
    ) LowerError!usize {
        for (self.span_pops.items) |popped| {
            const n = popped orelse {
                for (parent.slots.items) |slot| {
                    if (slot != null) continue;
                    try pops.append(self.allocator, "");
                    break;
                }
                continue;
            };
            if (parent.count(n) > 0) try pops.append(self.allocator, n);
        }
        std.mem.sort([]const u8, pops.items, {}, nameLessThan);
        var counts = try self.stack.nameCounts(self.allocator);
        defer counts.deinit(self.allocator);
        var outputs: usize = 0;
        var it = counts.iterator();
        while (it.next()) |e| {
            if (self.isSpanOutput(e.key_ptr.*)) outputs += e.value_ptr.* -| parent.count(e.key_ptr.*);
        }
        return outputs;
    }

    /// OP_ENDIF needs the same slots from both arms. Where only one arm has an
    /// `asm()` span that pops a slot of the enclosing scope or leaves an output,
    /// the other would have to drop that slot or push a made-up output, and the
    /// next span would pop a value the source never put there. Refuse instead.
    fn refuseUnequalSpanEffects(self: *LowerCtx, then_ctx: *const LowerCtx, else_ctx: *const LowerCtx) LowerError!void {
        var then_pops: std.ArrayListUnmanaged([]const u8) = .empty;
        defer then_pops.deinit(self.allocator);
        var else_pops: std.ArrayListUnmanaged([]const u8) = .empty;
        defer else_pops.deinit(self.allocator);
        const then_outputs = try then_ctx.armSpanEffect(&self.stack, &then_pops);
        const else_outputs = try else_ctx.armSpanEffect(&self.stack, &else_pops);
        if (then_outputs > 1 or else_outputs > 1) {
            std.log.warn(arm_output_message, .{});
            return LowerError.UnsupportedOperation;
        }
        var same = then_outputs == else_outputs and then_pops.items.len == else_pops.items.len;
        if (same) {
            for (then_pops.items, else_pops.items) |a, b| same = same and std.mem.eql(u8, a, b);
        }
        if (!same) {
            std.log.warn("stack lowering: the arms of an `if` have asm() spans with different effects on the stack: only one arm " ++
                "leaves an output, or the arms pop different slots of the enclosing scope (a missing `else` " ++
                "counts as an arm that does neither). The other path would get an operand the source does " ++
                "not have. Give both arms spans with the same effect, or move the span out of the `if`.", .{});
            return LowerError.UnsupportedOperation;
        }
        for (then_ctx.span_pops.items) |n| try self.noteSpanPop(n);
        self.helper_outputs = @max(then_ctx.helper_outputs, else_ctx.helper_outputs);
    }

    /// Whether the slot `name` holds an output of an `asm()` span.
    fn isSpanOutput(self: *const LowerCtx, name: []const u8) bool {
        return std.mem.endsWith(u8, name, span_output_suffix) or self.span_outputs.contains(name);
    }

    /// Whether the top slot, the result an `if` arm or a helper leaves, is a
    /// span output.
    fn leavesSpanOutput(self: *const LowerCtx) bool {
        return self.isSpanOutput(self.stack.peekAtDepth(0) orelse return false);
    }

    /// Drop what an inlined helper leaves on the stack besides its result: an
    /// unread parameter or local. Everywhere else the method epilogue removes
    /// it, but an `asm()` span in the caller would pop it as if it were a value
    /// the caller computed. The outputs of a span in the helper stay: leaving
    /// them there is what the span declares.
    ///
    /// `caller_slots` are the slots below the helper's arguments when its body
    /// started. The body can consume some of them; what is left of them is still
    /// at the bottom, in the same order.
    fn dropHelperLeftovers(
        self: *LowerCtx,
        caller_slots: []const ?[]const u8,
        result_on_top: bool,
    ) LowerError!void {
        const slots = try self.allocator.dupe(?[]const u8, self.stack.slots.items);
        defer self.allocator.free(slots);
        var own: usize = 0;
        var c: usize = 0;
        while (own < slots.len) : (own += 1) {
            while (c < caller_slots.len and !sameSlotName(caller_slots[c], slots[own])) c += 1;
            if (c >= caller_slots.len) break;
            c += 1;
        }
        const end = if (result_on_top) slots.len - 1 else slots.len;
        var i = own;
        while (i < end) : (i += 1) {
            const d = slots.len - 1 - i;
            const n = slots[i] orelse "";
            if (std.mem.endsWith(u8, n, span_output_suffix)) continue;
            if (self.isSpanOutput(n)) {
                self.helper_outputs += 1;
                const kept = try std.fmt.allocPrint(self.allocator, "{s}#{d}{s}", .{ n, self.helper_outputs, span_output_suffix });
                try self.owned_push_data.append(self.allocator, kept);
                try self.stack.renameAtDepth(self.allocator, d, kept);
            } else {
                try removeBranchValueAtDepth(self, d);
            }
        }
    }

    /// The part of `inlineMethodCall` after the body is lowered (N-264).
    fn inlineMethodCallTail(self: *LowerCtx, t: *InlineTask) LowerError!void {
        const method = t.method;
        const bind_name = t.bind_name;
        const saved_force_copy_bindings = &t.saved.?.force_copy_bindings;

        // The last binding's result should be on top of the stack. It is
        // identified here, by position, before any renaming below.
        var result_on_top = false;
        if (method.body.len > 0 and self.stack.depth() > 0) {
            if (self.stack.peekAtDepth(0)) |top_name| {
                result_on_top = std.mem.eql(u8, top_name, method.body[method.body.len - 1].name);
            }
        }

        const top_is_span_output = self.leavesSpanOutput();
        if (self.slots_read_by_position) try self.dropHelperLeftovers(t.caller_slots, result_on_top);
        t.restoreLocalBindings();
        if (result_on_top and top_is_span_output) try self.span_outputs.put(self.allocator, bind_name, {});

        // X-0004 / X-0005: what the helper left below its result under a name
        // it hid from the caller (an unread parameter, an unread local) must
        // not answer the caller's later read of that name once the caller's
        // slots are back under their names. It is renamed to a name no source
        // identifier can spell; the epilogue still removes it as before.
        var d: usize = if (result_on_top) 1 else 0;
        while (d < self.stack.depth()) : (d += 1) {
            const n = self.stack.peekAtDepth(d) orelse continue;
            for (t.hidden_names.items) |h| {
                if (std.mem.eql(u8, n, h)) {
                    const dead = try std.fmt.allocPrint(self.allocator, "{s}#{s}", .{ n, method.name });
                    try self.owned_push_data.append(self.allocator, dead);
                    try self.stack.renameAtDepth(self.allocator, d, dead);
                    break;
                }
            }
        }

        if (result_on_top) {
            const last_binding = method.body[method.body.len - 1];
            const last_binding_name = last_binding.name;
            try self.stack.renameAtDepth(self.allocator, 0, bind_name);
            const should_force_copy =
                self.isForceCopyBinding(last_binding_name) or
                switch (last_binding.value) {
                    .call, .method_call => true,
                    else => false,
                };
            if (should_force_copy) {
                try saved_force_copy_bindings.put(self.allocator, bind_name, {});
            }
        }

        // The caller's hidden slots get their names back.
        d = 0;
        while (d < self.stack.depth()) : (d += 1) {
            const n = self.stack.peekAtDepth(d) orelse continue;
            if (t.hidden_suffix.len > 0 and std.mem.endsWith(u8, n, t.hidden_suffix)) {
                try self.stack.renameAtDepth(self.allocator, d, n[0 .. n.len - t.hidden_suffix.len]);
            }
        }
    }

    /// X-0004 / X-0005: rename, for the duration of an inlined helper's body,
    /// every CALLER slot whose name is also one of the helper's own names (its
    /// parameters, its bindings including temporaries and arm-local ones, its
    /// loops' iteration variables; see `inlinedHelperNames`).
    ///
    /// Private helpers are inlined into the caller's stack, and slots are
    /// found by name, shallowest first. While the two methods shared one
    /// namespace, a name of the helper could resolve to, consume, or "rebind"
    /// a caller slot: an arm-local `let i` of the helper was merged as a
    /// rebind of the caller's `i` and consumed it (X-0005), and after the call
    /// a helper slot left under its name (an unread parameter or local)
    /// answered the caller's later read (X-0004). Hiding the caller's slot
    /// removes the collision before the body is lowered instead of repairing
    /// it afterwards. This replaces the old `__shadowed_` renaming, which only
    /// covered the topmost caller slot named like a parameter.
    ///
    /// Exempt (still visible) unless the name is one of the helper's
    /// parameters: a name the helper reads from its caller's scope
    /// (`helperReads`, e.g. `txPreimage`) and a contract property name, both
    /// of which the body has to find on the caller's side. The `arg_count`
    /// parameter slots on top are the helper's own and are never hidden.
    ///
    /// The hidden name is the original plus `#@<level>`, where level is one
    /// more than the deepest level already on the stack, so a helper inlined
    /// inside another helper (or inside one of its arms, whose stack is a
    /// copy) can never confuse its hidden slots with the outer call's. Only
    /// names change: no opcode is emitted. With no shared name nothing is
    /// renamed. The new names are owned by `owned_push_data`.
    fn hideCallerSlots(self: *LowerCtx, t: *InlineTask, arg_count: usize) LowerError!void {
        const method = t.method;
        var helper_names: std.ArrayListUnmanaged([]const u8) = .empty;
        defer helper_names.deinit(self.allocator);
        try inlinedHelperNames(self.allocator, method, &helper_names);
        const reads = try self.helperReads(method);
        for (helper_names.items) |n| try t.own_names.put(self.allocator, n, {});
        for (self.program.properties) |prop| _ = t.own_names.remove(prop.name);
        var reads_it = reads.keyIterator();
        while (reads_it.next()) |n| _ = t.own_names.remove(n.*);
        for (method.params) |p| try t.own_names.put(self.allocator, p.name, {});
        if (self.slot_origins) |origins| t.slot_origins = try origins.clone(self.allocator);
        var own_it = t.own_names.keyIterator();
        while (own_it.next()) |n| try t.slot_origins.put(self.allocator, n.*, null);

        var level: u64 = 0;
        var d: usize = 0;
        while (d < self.stack.depth()) : (d += 1) {
            const n = self.stack.peekAtDepth(d) orelse continue;
            const i = std.mem.lastIndexOf(u8, n, "#@") orelse continue;
            const k = std.fmt.parseInt(u64, n[i + 2 ..], 10) catch continue;
            if (k > level) level = k;
        }
        const suffix = try std.fmt.allocPrint(self.allocator, "#@{d}", .{level + 1});
        try self.owned_push_data.append(self.allocator, suffix);
        t.hidden_suffix = suffix;

        d = arg_count;
        while (d < self.stack.depth()) : (d += 1) {
            const n = self.stack.peekAtDepth(d) orelse continue;
            var is_helper_name = false;
            for (helper_names.items) |h| {
                if (std.mem.eql(u8, h, n)) is_helper_name = true;
            }
            if (!is_helper_name) continue;
            var is_param = false;
            for (method.params) |p| {
                if (std.mem.eql(u8, p.name, n)) is_param = true;
            }
            var exempt = reads.contains(n);
            for (self.program.properties) |prop| {
                if (std.mem.eql(u8, prop.name, n)) exempt = true;
            }
            if (!is_param and exempt) continue;
            const hidden = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ n, suffix });
            try self.owned_push_data.append(self.allocator, hidden);
            const origin = if (self.slot_origins) |origins| origins.get(n) orelse n else n;
            try t.slot_origins.put(self.allocator, hidden, origin);
            var known = false;
            for (t.hidden_names.items) |h| {
                if (std.mem.eql(u8, h, n)) known = true;
            }
            if (!known) try t.hidden_names.append(self.allocator, n);
            try self.stack.renameAtDepth(self.allocator, d, hidden);
        }
    }

    fn lowerLoadConst(self: *LowerCtx, bind_name: []const u8, value: types.ConstValue) !void {
        switch (value) {
            .boolean => |b| try self.emitPushBool(b),
            .integer => |n| try self.emitPushConstInteger(n),
            .big_integer => |s| try self.emitPushBigIntDecimal(s),
            .string => |s| {
                if (std.mem.startsWith(u8, s, "@ref:")) {
                    const ref_name = s[5..];
                    // Special case: if the referenced binding is an
                    // array_literal (metadata-only — no physical stack slot),
                    // alias the array metadata into the new binding name and
                    // emit nothing. The downstream checkMultiSig consumer will
                    // read elements via array_elements.
                    if (self.array_elements.get(ref_name)) |elems| {
                        const copy = try self.allocator.alloc([]const u8, elems.len);
                        @memcpy(copy, elems);
                        try self.setArrayElements(bind_name, copy);
                        if (self.array_lengths.get(ref_name)) |len| {
                            try self.array_lengths.put(self.allocator, bind_name, len);
                        }
                        return;
                    }
                    // Referenced value no longer on the stack — a compiler
                    // invariant violation (see lowerForLoop for the loop-
                    // consumption history). Fail loudly instead of relying on a
                    // silent OP_0 placeholder / an opaque VariableNotFound.
                    if (self.stack.findDepth(ref_name) == null) {
                        const slots_str = self.stack.debugSlots(self.allocator) catch null;
                        defer if (slots_str) |dbg| self.allocator.free(dbg);
                        std.log.warn(
                            "stack lowering: value '{s}' referenced by '{s}' is not on " ++
                                "the stack (stack: [{s}]). Refusing to emit a silent OP_0 " ++
                                "placeholder.",
                            .{ ref_name, bind_name, slots_str orelse "<unavailable>" },
                        );
                        return LowerError.SilentOpZeroRefused;
                    }
                    // Match TS reference compiler: consume only if ref target is
                    // a local binding in the current scope and this is the last
                    // use. No force-copy tracking — TS does not have it.
                    const consume = !self.copy_ref_aliases and self.hasLocalBinding(ref_name) and self.isLastUse(ref_name);
                    try self.bringToTop(ref_name, consume);
                    try self.stack.renameAtDepth(self.allocator, 0, bind_name);
                    return;
                }

                if (std.mem.eql(u8, s, "@this")) {
                    try self.emitPushInt(0);
                } else {
                    try self.emitPushHexString(s);
                }
            },
        }
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// Comma-separated names of the constructor-param properties (those with no
    /// initial value, i.e. the ones that occupy a deploy-time slot). Used only
    /// for the H1 diagnostic in `lowerPropertyRead`.
    fn knownCtorPropNames(self: *const LowerCtx) ![]u8 {
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        errdefer buf.deinit(self.allocator);
        var first = true;
        for (self.program.properties) |prop| {
            if (prop.initial_value != null) continue;
            if (!first) try buf.appendSlice(self.allocator, ", ");
            first = false;
            try buf.appendSlice(self.allocator, prop.name);
        }
        return buf.toOwnedSlice(self.allocator);
    }

    fn lowerPropertyRead(self: *LowerCtx, bind_name: []const u8, prop_name: []const u8) !void {
        // N-016: only a MUTABLE property ever lives on the stack
        // (deserialize_state / update_prop). A readonly property is a
        // deploy-time constant, so a slot that merely shares its name is a
        // param, local or temp — reading it made `this.target` return whatever
        // that slot held.
        const may_be_on_stack = for (self.program.properties) |prop| {
            if (std.mem.eql(u8, prop.name, prop_name)) break !prop.readonly;
        } else true;
        // Check if property has been updated on stack
        if (may_be_on_stack and self.updated_props.get(prop_name) != null) {
            if (self.stack.findDepth(prop_name)) |_| {
                try self.bringToTop(prop_name, false);
                try self.stack.renameAtDepth(self.allocator, 0, bind_name);
                return;
            }
        }
        // Property might be on stack from setup
        if (!may_be_on_stack) {} else if (self.stack.findDepth(prop_name)) |_| {
            try self.bringToTop(prop_name, false);
            try self.stack.renameAtDepth(self.allocator, 0, bind_name);
            return;
        }
        // Check if the property has an initial_value
        for (self.program.properties) |prop| {
            if (std.mem.eql(u8, prop.name, prop_name)) {
                if (prop.initial_value) |iv| {
                    switch (iv) {
                        .boolean => |b| try self.emitPushBool(b),
                        .integer => |n| try self.emitPushConstInteger(n),
                        .big_integer => |s| try self.emitPushBigIntDecimal(s),
                        .string => |s| try self.emitPushHexString(s),
                    }
                    try self.stack.push(self.allocator, bind_name);
                    self.trackDepth();
                    return;
                }
            }
        }
        // Not found on stack / initialized — push constructor param placeholder.
        // Determine param_index: count properties without initial_value before
        // this one. Zig signals "not a declared property" by never breaking, so
        // track it explicitly with `found`.
        var param_idx: u32 = 0;
        var found = false;
        for (self.program.properties) |prop| {
            if (std.mem.eql(u8, prop.name, prop_name)) {
                found = true;
                break;
            }
            if (prop.initial_value == null) param_idx += 1;
        }
        // #119 tail (H1): a property that reaches this fallback with no matching
        // constructor slot (found == false) has no deploy-time bytes of its own.
        // The previous behaviour left `param_idx` at the count of ctor-param
        // properties and emitted a placeholder for an UNRELATED constructor
        // argument — a silent-wrong-code path that splices the wrong value into
        // the locking script. Fail loudly instead. (A real constructor-param
        // property — readonly, or a mutable state field whose initial value is
        // spliced at deploy — is found and unaffected.)
        if (!found) {
            const known = self.knownCtorPropNames() catch null;
            defer if (known) |k| self.allocator.free(k);
            if (self.current_source_loc) |loc| {
                std.log.warn(
                    "stack lowering: property '{s}' at {s}:{d}:{d} is neither on " ++
                        "the stack, initialized, nor a constructor parameter, so it " ++
                        "has no deploy-time slot. Refusing to emit a placeholder for " ++
                        "an unrelated constructor argument (slot 0). Known " ++
                        "constructor-param properties: [{s}].",
                    .{ prop_name, loc.file, loc.line, if (loc.column > 0) loc.column - 1 else 0, known orelse "<unavailable>" },
                );
            } else {
                std.log.warn(
                    "stack lowering: property '{s}' is neither on the stack, " ++
                        "initialized, nor a constructor parameter, so it has no " ++
                        "deploy-time slot. Refusing to emit a placeholder for an " ++
                        "unrelated constructor argument (slot 0). Known " ++
                        "constructor-param properties: [{s}].",
                    .{ prop_name, known orelse "<unavailable>" },
                );
            }
            return LowerError.LoadPropNoConstructorSlot;
        }
        try self.emit(.{ .placeholder = .{ .param_index = param_idx, .param_name = prop_name } });
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerPropertyWrite(self: *LowerCtx, bind_name: []const u8, pw: types.PropertyWrite) !void {
        const consume = self.isLastUse(pw.value_ref);
        try self.bringToTop(pw.value_ref, consume);
        try self.stack.renameAtDepth(self.allocator, 0, pw.name);
        try self.updated_props.put(self.allocator, pw.name, {});

        // Remove stale entry via ROLL+DROP (unless inside branch)
        if (!self.in_branch) {
            var found_first = false;
            var old_depth: ?usize = null;
            // Scan from top (end of array) to bottom, finding first then stale duplicate
            const len = self.stack.slots.items.len;
            var scan: usize = 0;
            while (scan < len) : (scan += 1) {
                const depth_idx = len - 1 - scan;
                if (self.stack.slots.items[depth_idx]) |s| {
                    if (std.mem.eql(u8, s, pw.name)) {
                        if (found_first) {
                            old_depth = scan; // depth from top
                            break;
                        }
                        found_first = true;
                    }
                }
            }
            if (old_depth) |od| {
                if (od == 1) {
                    try self.emitOp(.op_nip);
                } else if (od == 2) {
                    // N-216: TS's `push 2 + roll(depth=2)` now folds to OP_ROT.
                    try self.emitOp(.op_rot);
                    try self.emitOp(.op_drop);
                } else {
                    try self.emitPushInt(@intCast(od));
                    try self.emitOp(.op_roll);
                    try self.emitOp(.op_drop);
                }
                try self.stack.removeAtDepth(self.allocator, od);
            }
        }
        _ = bind_name;
    }

    fn lowerBinaryOp(self: *LowerCtx, bind_name: []const u8, bop: types.ANFBinaryOp) !void {
        const bin_operands = [_][]const u8{ bop.left, bop.right };
        try self.bringToTopOperand(bop.left, &bin_operands);
        try self.bringToTopOperand(bop.right, &bin_operands);

        const is_bytes = if (bop.result_type) |t| std.mem.eql(u8, t, "bytes") else false;

        switch (bop.op) {
            .add => try self.emitOp(if (is_bytes) .op_cat else .op_add),
            .sub => try self.emitOp(.op_sub),
            .mul => try self.emitOp(.op_mul),
            .div => try self.emitOp(.op_div),
            .mod => try self.emitOp(.op_mod),
            .eq => try self.emitOp(if (is_bytes) .op_equal else .op_numequal),
            .neq => {
                try self.emitOp(if (is_bytes) .op_equal else .op_numequal);
                try self.emitOp(.op_not);
            },
            .lt => try self.emitOp(.op_lessthan),
            .gt => try self.emitOp(.op_greaterthan),
            .lte => try self.emitOp(.op_lessthanorequal),
            .gte => try self.emitOp(.op_greaterthanorequal),
            .and_op => try self.emitOp(.op_booland),
            .or_op => try self.emitOp(.op_boolor),
            .bitand => try self.emitOp(.op_and),
            .bitor => try self.emitOp(.op_or),
            .bitxor => try self.emitOp(.op_xor),
            .lshift => try self.emitOp(.op_lshift),
            .rshift => try self.emitOp(.op_rshift),
        }

        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        if (self.isForceCopyBinding(bop.left) or self.isForceCopyBinding(bop.right)) {
            try self.force_copy_bindings.put(self.allocator, bind_name, {});
        }
        self.trackDepth();
    }

    fn lowerUnaryOp(self: *LowerCtx, bind_name: []const u8, uop: types.ANFUnaryOp) !void {
        try self.bringToTopAuto(uop.operand);

        if (std.mem.eql(u8, uop.op, "-")) {
            try self.emitOp(.op_negate);
        } else if (std.mem.eql(u8, uop.op, "!")) {
            try self.emitOp(.op_not);
        } else if (std.mem.eql(u8, uop.op, "~")) {
            try self.emitOp(.op_invert);
        } else {
            // F-0414: any other operator used to emit nothing and rename the
            // operand slot, compiling `!flag` spelled "not" as `flag`. The
            // six peer tiers refuse it; so does this one.
            return LowerError.UnsupportedOperation;
        }

        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        if (self.isForceCopyBinding(uop.operand)) {
            try self.force_copy_bindings.put(self.allocator, bind_name, {});
        }
        self.trackDepth();
    }

    const BuiltinId = enum {
        sha256,
        hash160,
        hash256,
        ripemd160,
        checkSig,
        checkMultiSig,
        len,
        cat,
        num2bin,
        bin2num,
        abs,
        min,
        max,
        within,
        split,
        left,
        int2str,
        bool_builtin,
        unpack,
        assert,
        substr,
        array_access,
        reverseBytes,
        safediv,
        safemod,
        pow,
        mulDiv,
        percentOf,
        sqrt,
        gcd,
        divmod,
        log2,
        clamp,
        checkPreimage,
        // R-069: `exit`, `pack` and the `toByteString` cast were absent from
        // `builtin_map`, so contracts the other six tiers compile were
        // rejected here with InvalidBuiltin.
        exit_builtin,
        byte_string_cast,
        pack,
        right,
        extractHashPrevouts,
        extractLocktime,
        extractOutpoint,
        extractOutputHash,
        extractSigHashType,
        // R-069: the remaining BIP-143 field extractors. Only five of the
        // twelve were mapped; the other seven failed to lower at all.
        extractVersion,
        extractHashSequence,
        extractInputIndex,
        extractScriptCode,
        extractAmount,
        extractSequence,
        extractOutputs,
        buildChangeOutput,
        computeStateOutput,
        computeStateOutputHash,
        sign,
        verifyRabinSig,
        verifyWOTS,
        verifyWOTSPlus,
        ecNegate,
        ecOnCurve,
        ecMulGen,
        ecModReduce,
        ecEncodeCompressed,
        ecMakePoint,
        ecPointX,
        ecPointY,
        // Wave 3 placeholders
        sha256Compress,
        sha256Finalize,
        blake3,
        ecAdd,
        ecMul,
        slhDsaVerify,
        // NIST P-256
        verifyECDSA_P256,
        p256Add,
        p256Mul,
        p256MulGen,
        p256Negate,
        p256OnCurve,
        p256EncodeCompressed,
        // NIST P-384
        verifyECDSA_P384,
        p384Add,
        p384Mul,
        p384MulGen,
        p384Negate,
        p384OnCurve,
        p384EncodeCompressed,
        // Baby Bear field arithmetic
        bbFieldAdd,
        bbFieldSub,
        bbFieldMul,
        bbFieldInv,
        // Baby Bear quartic extension field arithmetic
        bbExt4Mul0,
        bbExt4Mul1,
        bbExt4Mul2,
        bbExt4Mul3,
        bbExt4Inv0,
        bbExt4Inv1,
        bbExt4Inv2,
        bbExt4Inv3,
        // KoalaBear field arithmetic
        kbFieldAdd,
        kbFieldSub,
        kbFieldMul,
        kbFieldInv,
        // KoalaBear quartic extension field arithmetic
        kbExt4Mul0,
        kbExt4Mul1,
        kbExt4Mul2,
        kbExt4Mul3,
        kbExt4Inv0,
        kbExt4Inv1,
        kbExt4Inv2,
        kbExt4Inv3,
        // BN254 field arithmetic
        bn254FieldAdd,
        bn254FieldSub,
        bn254FieldMul,
        bn254FieldInv,
        bn254FieldNeg,
        // BN254 G1 point operations
        bn254G1Add,
        bn254G1ScalarMul,
        bn254G1Negate,
        bn254G1OnCurve,
        // Poseidon2 KoalaBear Merkle
        poseidon2MerkleRoot,
        // Merkle proof verification
        merkleRootSha256,
        merkleRootHash256,
        super_call,
    };

    // F-0518: only names some Rúnar surface can spell. `size`, `blake3` and
    // `slhDsaVerify` used to be listed too: no typechecker registers them, so
    // they were reachable only from `--ir` input, where the six other tiers
    // refuse them as unknown functions. An unlisted name is InvalidBuiltin.
    // F-0410: the same held for `buildStateOutput`, `getStateScript` and
    // `deserializeState`. The last two have ANF kinds of their own.
    // Every name here except `super` (constructor only) needs an arity rule in
    // ir/builtin_arity.zig, or `--ir` accepts it with any argument count.
    const builtin_map = std.StaticStringMap(BuiltinId).initComptime(.{
        .{ "sha256", .sha256 },
        .{ "hash160", .hash160 },
        .{ "hash256", .hash256 },
        .{ "ripemd160", .ripemd160 },
        .{ "checkSig", .checkSig },
        .{ "checkMultiSig", .checkMultiSig },
        .{ "len", .len },
        .{ "cat", .cat },
        .{ "num2bin", .num2bin },
        .{ "bin2num", .bin2num },
        .{ "abs", .abs },
        .{ "min", .min },
        .{ "max", .max },
        .{ "within", .within },
        .{ "split", .split },
        .{ "left", .left },
        .{ "int2str", .int2str },
        .{ "bool", .bool_builtin },
        .{ "unpack", .unpack },
        .{ "assert", .assert },
        .{ "substr", .substr },
        .{ "__array_access", .array_access },
        .{ "reverseBytes", .reverseBytes },
        .{ "safediv", .safediv },
        .{ "safemod", .safemod },
        .{ "pow", .pow },
        .{ "mulDiv", .mulDiv },
        .{ "percentOf", .percentOf },
        .{ "sqrt", .sqrt },
        .{ "gcd", .gcd },
        .{ "divmod", .divmod },
        .{ "log2", .log2 },
        .{ "clamp", .clamp },
        .{ "checkPreimage", .checkPreimage },
        .{ "exit", .exit_builtin },
        .{ "pack", .pack },
        .{ "toByteString", .byte_string_cast },
        .{ "right", .right },
        .{ "extractHashPrevouts", .extractHashPrevouts },
        .{ "extractLocktime", .extractLocktime },
        .{ "extractOutpoint", .extractOutpoint },
        .{ "extractOutputHash", .extractOutputHash },
        .{ "extractSigHashType", .extractSigHashType },
        .{ "extractVersion", .extractVersion },
        .{ "extractHashSequence", .extractHashSequence },
        .{ "extractInputIndex", .extractInputIndex },
        .{ "extractScriptCode", .extractScriptCode },
        .{ "extractAmount", .extractAmount },
        .{ "extractSequence", .extractSequence },
        .{ "extractOutputs", .extractOutputs },
        .{ "buildChangeOutput", .buildChangeOutput },
        .{ "computeStateOutput", .computeStateOutput },
        .{ "computeStateOutputHash", .computeStateOutputHash },
        .{ "sign", .sign },
        .{ "verifyRabinSig", .verifyRabinSig },
        .{ "verifyWOTS", .verifyWOTS },
        .{ "verifyWOTSPlus", .verifyWOTSPlus },
        .{ "ecNegate", .ecNegate },
        .{ "ecOnCurve", .ecOnCurve },
        .{ "ecMulGen", .ecMulGen },
        .{ "ecModReduce", .ecModReduce },
        .{ "ecEncodeCompressed", .ecEncodeCompressed },
        .{ "ecMakePoint", .ecMakePoint },
        .{ "ecPointX", .ecPointX },
        .{ "ecPointY", .ecPointY },
        .{ "sha256Compress", .sha256Compress },
        .{ "sha256Finalize", .sha256Finalize },
        .{ "blake3Compress", .blake3 },
        .{ "blake3Hash", .blake3 },
        .{ "ecAdd", .ecAdd },
        .{ "ecMul", .ecMul },
        .{ "verifySLHDSA_SHA2_128s", .slhDsaVerify },
        .{ "verifySLHDSA_SHA2_128f", .slhDsaVerify },
        .{ "verifySLHDSA_SHA2_192s", .slhDsaVerify },
        .{ "verifySLHDSA_SHA2_192f", .slhDsaVerify },
        .{ "verifySLHDSA_SHA2_256s", .slhDsaVerify },
        .{ "verifySLHDSA_SHA2_256f", .slhDsaVerify },
        .{ "bbFieldAdd", .bbFieldAdd },
        .{ "bbFieldSub", .bbFieldSub },
        .{ "bbFieldMul", .bbFieldMul },
        .{ "bbFieldInv", .bbFieldInv },
        .{ "bbExt4Mul0", .bbExt4Mul0 },
        .{ "bbExt4Mul1", .bbExt4Mul1 },
        .{ "bbExt4Mul2", .bbExt4Mul2 },
        .{ "bbExt4Mul3", .bbExt4Mul3 },
        .{ "bbExt4Inv0", .bbExt4Inv0 },
        .{ "bbExt4Inv1", .bbExt4Inv1 },
        .{ "bbExt4Inv2", .bbExt4Inv2 },
        .{ "bbExt4Inv3", .bbExt4Inv3 },
        .{ "kbFieldAdd", .kbFieldAdd },
        .{ "kbFieldSub", .kbFieldSub },
        .{ "kbFieldMul", .kbFieldMul },
        .{ "kbFieldInv", .kbFieldInv },
        .{ "kbExt4Mul0", .kbExt4Mul0 },
        .{ "kbExt4Mul1", .kbExt4Mul1 },
        .{ "kbExt4Mul2", .kbExt4Mul2 },
        .{ "kbExt4Mul3", .kbExt4Mul3 },
        .{ "kbExt4Inv0", .kbExt4Inv0 },
        .{ "kbExt4Inv1", .kbExt4Inv1 },
        .{ "kbExt4Inv2", .kbExt4Inv2 },
        .{ "kbExt4Inv3", .kbExt4Inv3 },
        .{ "bn254FieldAdd", .bn254FieldAdd },
        .{ "bn254FieldSub", .bn254FieldSub },
        .{ "bn254FieldMul", .bn254FieldMul },
        .{ "bn254FieldInv", .bn254FieldInv },
        .{ "bn254FieldNeg", .bn254FieldNeg },
        .{ "bn254G1Add", .bn254G1Add },
        .{ "bn254G1ScalarMul", .bn254G1ScalarMul },
        .{ "bn254G1Negate", .bn254G1Negate },
        .{ "bn254G1OnCurve", .bn254G1OnCurve },
        .{ "merkleRootPoseidon2KB", .poseidon2MerkleRoot },
        .{ "merkleRootSha256", .merkleRootSha256 },
        .{ "merkleRootHash256", .merkleRootHash256 },
        .{ "super", .super_call },
        // NIST P-256
        .{ "verifyECDSA_P256", .verifyECDSA_P256 },
        .{ "p256Add", .p256Add },
        .{ "p256Mul", .p256Mul },
        .{ "p256MulGen", .p256MulGen },
        .{ "p256Negate", .p256Negate },
        .{ "p256OnCurve", .p256OnCurve },
        .{ "p256EncodeCompressed", .p256EncodeCompressed },
        // NIST P-384
        .{ "verifyECDSA_P384", .verifyECDSA_P384 },
        .{ "p384Add", .p384Add },
        .{ "p384Mul", .p384Mul },
        .{ "p384MulGen", .p384MulGen },
        .{ "p384Negate", .p384Negate },
        .{ "p384OnCurve", .p384OnCurve },
        .{ "p384EncodeCompressed", .p384EncodeCompressed },
    });

    fn lowerBuiltinCall(self: *LowerCtx, bind_name: []const u8, call: types.ANFBuiltinCall) LowerError!void {
        const args = call.args;

        const id = builtin_map.get(call.name) orelse return LowerError.InvalidBuiltin;

        switch (id) {
            .sha256 => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_sha256),
            .hash160 => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_hash160),
            .hash256 => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_hash256),
            .ripemd160 => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_ripemd160),
            .checkSig => try self.lowerCheckSig(bind_name, args),
            .checkMultiSig => try self.lowerCheckMultiSig(bind_name, args),
            .len => try self.lowerLen(bind_name, args),
            .cat => try self.lowerCat(bind_name, args),
            .num2bin => try self.lowerNum2Bin(bind_name, args),
            .bin2num => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_bin2num),
            .abs => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_abs),
            .min => try self.lowerSimpleBinaryBuiltin(bind_name, args, .op_min),
            .max => try self.lowerSimpleBinaryBuiltin(bind_name, args, .op_max),
            .within => try self.lowerWithin(bind_name, args),
            .split => try self.lowerSplit(bind_name, args),
            .left => try self.lowerLeft(bind_name, args),
            .int2str => try self.lowerNum2Bin(bind_name, args),
            .bool_builtin => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_0notequal),
            .unpack => try self.lowerSimpleUnaryBuiltin(bind_name, args, .op_bin2num),
            .assert => try self.lowerAssertBuiltin(bind_name, args),
            .substr => try self.lowerSubstr(bind_name, args),
            .array_access => try self.lowerArrayAccess(bind_name, args),
            .reverseBytes => try self.lowerReverseBytes(bind_name, args),
            .safediv => try self.lowerSafeDiv(bind_name, args),
            .safemod => try self.lowerSafeMod(bind_name, args),
            .pow => try self.lowerPow(bind_name, args),
            .mulDiv => try self.lowerMulDiv(bind_name, args),
            .percentOf => try self.lowerPercentOf(bind_name, args),
            .sqrt => try self.lowerSqrt(bind_name, args),
            .gcd => try self.lowerGcd(bind_name, args),
            .divmod => try self.lowerDivMod(bind_name, args),
            .log2 => try self.lowerLog2(bind_name, args),
            .clamp => try self.lowerClamp(bind_name, args),
            // Builtin-call dispatch path: reached only for a `call` node named
            // checkPreimage, which anf_lower never emits (it lowers manual
            // checkPreimage() into a dedicated check_preimage node carrying the
            // sighash flag). Default flag (0 = ALL|FORKID) is correct here.
            .checkPreimage => try self.lowerCheckPreimage(bind_name, args, 0, false),
            .exit_builtin => try self.lowerExitBuiltin(bind_name, args),
            .byte_string_cast => try self.lowerByteStringCast(bind_name, args),
            .pack => try self.lowerPack(bind_name, args),
            .right => try self.lowerRight(bind_name, args),
            .extractHashPrevouts,
            .extractLocktime,
            .extractOutpoint,
            .extractOutputHash,
            .extractSigHashType,
            .extractVersion,
            .extractHashSequence,
            .extractInputIndex,
            .extractScriptCode,
            .extractAmount,
            .extractSequence,
            .extractOutputs,
            => try self.lowerExtractor(bind_name, id, args),
            .sign => try self.lowerSign(bind_name, args),
            .buildChangeOutput => try self.lowerBuildChangeOutput(bind_name, args),
            .computeStateOutput => try self.lowerComputeStateOutput(bind_name, args),
            .computeStateOutputHash => try self.lowerComputeStateOutputHash(bind_name, args),
            .verifyRabinSig => try self.lowerCryptoBuiltin(bind_name, args, .verify_rabin_sig),
            .verifyWOTS, .verifyWOTSPlus => {
                const crypto_builtin = crypto_builtins.classify(call.name) orelse return LowerError.InvalidBuiltin;
                try self.lowerPqBuiltin(bind_name, args, crypto_builtin);
            },
            .ecNegate => try self.lowerEcBuiltin(bind_name, args, .ec_negate),
            .ecOnCurve => try self.lowerEcBuiltin(bind_name, args, .ec_on_curve),
            .ecMulGen => try self.lowerEcBuiltin(bind_name, args, .ec_mul_gen),
            .ecModReduce => try self.lowerCryptoBuiltin(bind_name, args, .ec_mod_reduce),
            .ecEncodeCompressed => try self.lowerCryptoBuiltin(bind_name, args, .ec_encode_compressed),
            .ecMakePoint => try self.lowerCryptoBuiltin(bind_name, args, .ec_make_point),
            .ecPointX => try self.lowerCryptoBuiltin(bind_name, args, .ec_point_x),
            .ecPointY => try self.lowerCryptoBuiltin(bind_name, args, .ec_point_y),
            .ecAdd => try self.lowerEcBuiltin(bind_name, args, .ec_add),
            .ecMul => try self.lowerEcBuiltin(bind_name, args, .ec_mul),
            .sha256Compress => try self.lowerSha256Builtin(bind_name, args, .compress),
            .sha256Finalize => try self.lowerSha256Builtin(bind_name, args, .finalize),
            .blake3 => {
                const crypto_builtin = crypto_builtins.classify(call.name) orelse return LowerError.InvalidBuiltin;
                try self.lowerBlake3Builtin(bind_name, args, crypto_builtin);
            },
            .slhDsaVerify => {
                const crypto_builtin = crypto_builtins.classify(call.name) orelse return LowerError.InvalidBuiltin;
                try self.lowerPqBuiltin(bind_name, args, crypto_builtin);
            },
            // Baby Bear field arithmetic
            .bbFieldAdd => try self.lowerBBBuiltin(bind_name, args, .bb_field_add),
            .bbFieldSub => try self.lowerBBBuiltin(bind_name, args, .bb_field_sub),
            .bbFieldMul => try self.lowerBBBuiltin(bind_name, args, .bb_field_mul),
            .bbFieldInv => try self.lowerBBBuiltin(bind_name, args, .bb_field_inv),
            // Baby Bear quartic extension field arithmetic
            .bbExt4Mul0 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_mul0),
            .bbExt4Mul1 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_mul1),
            .bbExt4Mul2 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_mul2),
            .bbExt4Mul3 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_mul3),
            .bbExt4Inv0 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_inv0),
            .bbExt4Inv1 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_inv1),
            .bbExt4Inv2 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_inv2),
            .bbExt4Inv3 => try self.lowerBBBuiltin(bind_name, args, .bb_ext4_inv3),
            // KoalaBear field arithmetic
            .kbFieldAdd => try self.lowerKBBuiltin(bind_name, args, .kb_field_add),
            .kbFieldSub => try self.lowerKBBuiltin(bind_name, args, .kb_field_sub),
            .kbFieldMul => try self.lowerKBBuiltin(bind_name, args, .kb_field_mul),
            .kbFieldInv => try self.lowerKBBuiltin(bind_name, args, .kb_field_inv),
            // KoalaBear quartic extension field arithmetic
            .kbExt4Mul0 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_mul0),
            .kbExt4Mul1 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_mul1),
            .kbExt4Mul2 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_mul2),
            .kbExt4Mul3 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_mul3),
            .kbExt4Inv0 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_inv0),
            .kbExt4Inv1 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_inv1),
            .kbExt4Inv2 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_inv2),
            .kbExt4Inv3 => try self.lowerKBBuiltin(bind_name, args, .kb_ext4_inv3),
            // BN254 field arithmetic
            .bn254FieldAdd => try self.lowerBN254Builtin(bind_name, args, .bn254_field_add),
            .bn254FieldSub => try self.lowerBN254Builtin(bind_name, args, .bn254_field_sub),
            .bn254FieldMul => try self.lowerBN254Builtin(bind_name, args, .bn254_field_mul),
            .bn254FieldInv => try self.lowerBN254Builtin(bind_name, args, .bn254_field_inv),
            .bn254FieldNeg => try self.lowerBN254Builtin(bind_name, args, .bn254_field_neg),
            // BN254 G1 point operations
            .bn254G1Add => try self.lowerBN254Builtin(bind_name, args, .bn254_g1_add),
            .bn254G1ScalarMul => try self.lowerBN254Builtin(bind_name, args, .bn254_g1_scalar_mul),
            .bn254G1Negate => try self.lowerBN254Builtin(bind_name, args, .bn254_g1_negate),
            .bn254G1OnCurve => try self.lowerBN254Builtin(bind_name, args, .bn254_g1_on_curve),
            // Poseidon2 KoalaBear Merkle
            .poseidon2MerkleRoot => try self.lowerPoseidon2MerkleBuiltin(bind_name, args),
            // Merkle proof verification
            .merkleRootSha256 => try self.lowerMerkleBuiltin(bind_name, args, call.name, .merkle_root_sha256),
            .merkleRootHash256 => try self.lowerMerkleBuiltin(bind_name, args, call.name, .merkle_root_hash256),
            // NIST P-256
            .verifyECDSA_P256 => try self.lowerNistEcBuiltin(bind_name, args, .verify_ecdsa_p256),
            .p256Add => try self.lowerNistEcBuiltin(bind_name, args, .p256_add),
            .p256Mul => try self.lowerNistEcBuiltin(bind_name, args, .p256_mul),
            .p256MulGen => try self.lowerNistEcBuiltin(bind_name, args, .p256_mul_gen),
            .p256Negate => try self.lowerNistEcBuiltin(bind_name, args, .p256_negate),
            .p256OnCurve => try self.lowerNistEcBuiltin(bind_name, args, .p256_on_curve),
            .p256EncodeCompressed => try self.lowerNistEcBuiltin(bind_name, args, .p256_encode_compressed),
            // NIST P-384
            .verifyECDSA_P384 => try self.lowerNistEcBuiltin(bind_name, args, .verify_ecdsa_p384),
            .p384Add => try self.lowerNistEcBuiltin(bind_name, args, .p384_add),
            .p384Mul => try self.lowerNistEcBuiltin(bind_name, args, .p384_mul),
            .p384MulGen => try self.lowerNistEcBuiltin(bind_name, args, .p384_mul_gen),
            .p384Negate => try self.lowerNistEcBuiltin(bind_name, args, .p384_negate),
            .p384OnCurve => try self.lowerNistEcBuiltin(bind_name, args, .p384_on_curve),
            .p384EncodeCompressed => try self.lowerNistEcBuiltin(bind_name, args, .p384_encode_compressed),
            // super() is the constructor superclass call — no-op in Bitcoin Script
            // No opcode, so no stack slot either (F-072).
            .super_call => {},
        }
    }

    fn lowerCryptoBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: crypto_builtins.CryptoBuiltin) LowerError!void {
        // F-0018: exact, not a lower bound. Every argument is pushed and popped
        // from the stack model, and the emitter consumes a fixed number, so a
        // surplus argument stays on the real stack and every later pick lands
        // one slot off (for verifyRabinSig the fifth argument IS the modulus
        // the script checks). The --ir loader refuses these by name
        // (ir/builtin_arity.zig); this also covers a name that table does not
        // carry, such as the `blake3` alias. Same rule in the eight sibling
        // family lowerers below.
        if (args.len != crypto_builtins.requiredArgCount(builtin)) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var emitted: std.ArrayListUnmanaged(crypto_emitters.CryptoInstruction) = .empty;
        defer emitted.deinit(self.allocator);
        crypto_emitters.appendBuiltinInstructions(&emitted, self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NotImplemented => return error.InvalidBuiltin,
        };

        for (emitted.items) |inst| {
            switch (inst) {
                .op_name => |name| {
                    const opcode = opcodes.byName(name) orelse return LowerError.InvalidBuiltin;
                    // N-467: the one OP_IF these emitters write (ecEncodeCompressed)
                    // is an `if` StackOp in TS (ec-codegen.ts).
                    switch (opcode) {
                        .op_if => try self.openIfOp(),
                        .op_endif => try self.closeIfOp(),
                        else => try self.emitOp(opcode),
                    }
                },
                .push_int => |n| try self.emitPushInt(n),
                .push_data => |data| try self.emitPushData(data),
            }
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerSha256Builtin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: sha256_emitters.Sha256Builtin) LowerError!void {
        if (args.len != sha256_emitters.requiredArgCount(builtin)) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var emitted: std.ArrayListUnmanaged(sha256_emitters.Sha256Instruction) = .empty;
        defer emitted.deinit(self.allocator);
        sha256_emitters.appendBuiltinInstructions(&emitted, self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBuiltin,
        };

        for (emitted.items) |inst| {
            switch (inst) {
                .op_name => |name| {
                    const opcode = opcodes.byName(name) orelse return LowerError.InvalidBuiltin;
                    try self.emitOp(opcode);
                },
                .push_int => |n| try self.emitPushInt(n),
                .push_data => |data| try self.emitPushData(data),
            }
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerBlake3Builtin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: crypto_builtins.CryptoBuiltin) LowerError!void {
        const blake_builtin = switch (builtin) {
            .blake3_compress => blake3_emitters.Blake3Builtin.compress,
            .blake3_hash => blake3_emitters.Blake3Builtin.hash,
            .blake3 => blake3_emitters.Blake3Builtin.blake3,
            else => return LowerError.InvalidBuiltin,
        };
        if (args.len != crypto_builtins.requiredArgCount(builtin)) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var emitted: std.ArrayListUnmanaged(blake3_emitters.Blake3Instruction) = .empty;
        defer emitted.deinit(self.allocator);
        blake3_emitters.appendBuiltinInstructions(&emitted, self.allocator, blake_builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBuiltin,
        };

        for (emitted.items) |inst| {
            switch (inst) {
                .op_name => |name| {
                    const opcode = opcodes.byName(name) orelse return LowerError.InvalidBuiltin;
                    try self.emitOp(opcode);
                },
                .push_int => |n| try self.emitPushInt(n),
                .push_data => |data| try self.emitPushData(data),
            }
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerPqBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: crypto_builtins.CryptoBuiltin) LowerError!void {
        if (args.len != crypto_builtins.requiredArgCount(builtin)) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var emitted: std.ArrayListUnmanaged(pq_emitters.CryptoInstruction) = .empty;
        defer emitted.deinit(self.allocator);
        pq_emitters.appendBuiltinInstructions(&emitted, self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidBuiltin,
        };

        for (emitted.items) |inst| {
            switch (inst) {
                .op_name => |name| {
                    const opcode = opcodes.byName(name) orelse return LowerError.InvalidBuiltin;
                    // N-467: every OP_IF the WOTS / SLH-DSA emitters write is
                    // an `if` StackOp in TS (wots-codegen.ts, slh-dsa-codegen.ts).
                    switch (opcode) {
                        .op_if => try self.openIfOp(),
                        .op_endif => try self.closeIfOp(),
                        else => try self.emitOp(opcode),
                    }
                },
                .push_int => |n| try self.emitPushInt(n),
                .push_data => |data| try self.emitPushData(data),
            }
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn emitEcStackOp(self: *LowerCtx, op: ec_emitters.StackOp) LowerError!void {
        switch (op) {
            .push => |value| switch (value) {
                .bytes => |bytes| {
                    const owned = try self.allocator.dupe(u8, bytes);
                    try self.emitOwnedPushData(owned);
                },
                .integer => |n| try self.emitPushInt(n),
                .boolean => |b| try self.emitPushBool(b),
                .big_int_decimal => |d| try self.emitPushBigIntDecimal(d),
            },
            .dup => try self.emitOp(.op_dup),
            .swap => try self.emitOp(.op_swap),
            .drop => try self.emitOp(.op_drop),
            .nip => try self.emitOp(.op_nip),
            .over => try self.emitOp(.op_over),
            .rot => try self.emitOp(.op_rot),
            .tuck => try self.emitOp(.op_tuck),
            .roll => |depth| {
                try self.emitPushInt(@intCast(depth));
                try self.emitOp(.op_roll);
            },
            .pick => |depth| {
                try self.emitPushInt(@intCast(depth));
                try self.emitOp(.op_pick);
            },
            .opcode => |name| {
                const opcode = opcodes.byName(name) orelse return LowerError.InvalidBuiltin;
                try self.emitOp(opcode);
            },
            .@"if" => |stack_if| {
                try self.emitOp(.op_if);
                // N-467: as in TS, only the if-op itself carries the binding's
                // location. Its arm ops and OP_ELSE / OP_ENDIF carry none (the
                // emitter lets the arm's first op inherit the if's).
                const if_loc = self.current_source_loc;
                self.current_source_loc = null;
                defer self.current_source_loc = if_loc;
                for (stack_if.then) |then_op| {
                    try self.emitEcStackOp(then_op);
                }
                if (stack_if.@"else") |else_ops| {
                    try self.emitOp(.op_else);
                    for (else_ops) |else_op| {
                        try self.emitEcStackOp(else_op);
                    }
                }
                try self.emitOp(.op_endif);
            },
        }
    }

    fn lowerEcBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: crypto_builtins.CryptoBuiltin) LowerError!void {
        if (args.len != crypto_builtins.requiredArgCount(builtin)) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var bundle = ec_emitters.buildBuiltinOps(self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.UnsupportedBuiltin => return error.InvalidBuiltin,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();

        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerNistEcBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: crypto_builtins.CryptoBuiltin) LowerError!void {
        if (args.len != crypto_builtins.requiredArgCount(builtin)) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var bundle = nist_ec_emitters.buildBuiltinOps(self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();

        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerBBBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: babybear_emitters.BBBuiltin) LowerError!void {
        const required: usize = switch (builtin) {
            .bb_field_add, .bb_field_sub, .bb_field_mul => 2,
            .bb_field_inv => 1,
            .bb_ext4_mul0, .bb_ext4_mul1, .bb_ext4_mul2, .bb_ext4_mul3 => 8,
            .bb_ext4_inv0, .bb_ext4_inv1, .bb_ext4_inv2, .bb_ext4_inv3 => 4,
        };
        if (args.len != required) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var bundle = babybear_emitters.buildBuiltinOps(self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();

        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerKBBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: koalabear_emitters.KBBuiltin) LowerError!void {
        const required: usize = switch (builtin) {
            .kb_field_add, .kb_field_sub, .kb_field_mul => 2,
            .kb_field_inv => 1,
            .kb_ext4_mul0, .kb_ext4_mul1, .kb_ext4_mul2, .kb_ext4_mul3 => 8,
            .kb_ext4_inv0, .kb_ext4_inv1, .kb_ext4_inv2, .kb_ext4_inv3 => 4,
        };
        if (args.len != required) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var bundle = koalabear_emitters.buildBuiltinOps(self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();

        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerBN254Builtin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, builtin: bn254_emitters.BN254Builtin) LowerError!void {
        const required: usize = switch (builtin) {
            .bn254_field_add, .bn254_field_sub, .bn254_field_mul, .bn254_g1_add, .bn254_g1_scalar_mul => 2,
            .bn254_field_inv, .bn254_field_neg, .bn254_g1_negate, .bn254_g1_on_curve => 1,
        };
        if (args.len != required) return LowerError.InvalidBuiltin;

        for (args) |arg| {
            try self.bringToTopOperand(arg, args);
        }
        for (args) |_| {
            _ = self.stack.pop();
        }

        var bundle = bn254_emitters.buildBuiltinOps(self.allocator, builtin) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();

        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerPoseidon2MerkleBuiltin(
        self: *LowerCtx,
        bind_name: []const u8,
        args: []const []const u8,
    ) LowerError!void {
        // args: [leaf_0..leaf_7, sib0_0..sib0_7, ..., sib(D-1)_0..sib(D-1)_7, index, depth]
        // depth must be a compile-time constant (last argument). Mirrors Go's
        // lowerMerkleRootPoseidon2KB (codegen/stack.go) step for step (N-254).
        const n_args = args.len;
        if (n_args < 10) return LowerError.InvalidBuiltin;

        const depth_arg = args[n_args - 1];
        const depth_value = self.literalIntAt(depth_arg) orelse {
            std.log.warn(
                "merkleRootPoseidon2KB: depth (last argument) must be a compile-time constant integer literal",
                .{},
            );
            return LowerError.MerkleDepthOutOfRange;
        };
        // The bound is 32, not 64 (R-172 / Go's poseidon2MerkleMaxDepth): the
        // emitter's roll counts grow quadratically in depth.
        if (depth_value < 1 or depth_value > 32) {
            std.log.warn(
                "merkleRootPoseidon2KB: depth must be between 1 and 32, got {d}",
                .{depth_value},
            );
            return LowerError.MerkleDepthOutOfRange;
        }

        // Validate argument count: 8 leaf + depth*8 proof + 1 index + 1 depth.
        const expected_args: usize = 8 + @as(usize, @intCast(depth_value)) * 8 + 1 + 1;
        if (n_args != expected_args) return LowerError.InvalidBuiltin;

        // Remove depth from the real stack FIRST (compile-time constant, not runtime).
        // A depth binding that is read again stays.
        if (self.stack.findDepth(depth_arg) != null and self.operandConsume(depth_arg, args)) {
            try self.bringToTop(depth_arg, true);
            try self.emitOp(.op_drop);
            _ = self.stack.pop();
        }

        // Bring all runtime args (leaf*8 + proof*depth*8 + index) to stack top in order.
        const runtime_args = args[0 .. n_args - 1];
        for (runtime_args, 0..) |arg, i| {
            try self.bringToTopOperand(arg, args);
            // F-0046: every leaf/sibling limb must be canonical (0 <= x < p);
            // the index (last runtime arg) has its own R-120 gate. Mirrors Go.
            if (i < runtime_args.len - 1) {
                var gate = try poseidon2_merkle.buildPoseidon2KBCanonicalLimbGateOps(self.allocator);
                defer gate.deinit();
                for (gate.ops) |op| {
                    try self.emitEcStackOp(op);
                }
            }
        }
        // Pop all runtime args -- the codegen consumes them and produces 8 results.
        for (runtime_args) |_| {
            _ = self.stack.pop();
        }

        var bundle = poseidon2_merkle.buildPoseidon2MerkleRootOps(self.allocator, @intCast(depth_value)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();
        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        // The codegen leaves 8 elements on the stack (root_0..root_7, root_7
        // on top) but the type system models the result as a single `bigint`
        // (CL-BUG-099 / R-056). Pack the eight limbs into one Script integer
        // instead of discarding seven of them with OP_NIP -- base-2^32
        // packing is injective over the full root, so equality on the packed
        // value is equality on all eight limbs. Mirrors Go's
        // EmitPoseidon2RootPack, ported the same way to Rust (N-237) and
        // Ruby (N-248).
        var pack_bundle = try poseidon2_merkle.buildPoseidon2RootPackOps(self.allocator);
        defer pack_bundle.deinit();
        for (pack_bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerMerkleBuiltin(
        self: *LowerCtx,
        bind_name: []const u8,
        args: []const []const u8,
        func_name: []const u8,
        builtin: merkle_emitters.MerkleBuiltin,
    ) LowerError!void {
        // args: [leaf, proof, index, depth]
        // depth must be a compile-time constant
        if (args.len != 4) return LowerError.InvalidBuiltin;

        // Extract depth constant from ANF binding
        const depth_arg = args[3];
        const depth_value = self.literalIntAt(depth_arg) orelse {
            // R-238: not "unknown builtin" either — the builtin is fine, its
            // depth is not a compile-time constant.
            std.log.warn(
                "{s}: depth (4th argument) must be a compile-time constant integer literal",
                .{func_name},
            );
            return LowerError.MerkleDepthOutOfRange;
        };
        if (depth_value < 1 or depth_value > 64) {
            // R-238: same wording the go / rust / ruby / ts / python tiers use,
            // so a cross-tier diff of the diagnostics is about the tiers rather
            // than about five spellings of one sentence.
            std.log.warn(
                "{s}: depth must be between 1 and 64, got {d}",
                .{ func_name, depth_value },
            );
            return LowerError.MerkleDepthOutOfRange;
        }

        // Remove depth from the real stack FIRST (compile-time constant, not runtime).
        // A depth binding that is read again stays.
        if (self.stack.findDepth(depth_arg) != null and self.operandConsume(depth_arg, args)) {
            try self.bringToTop(depth_arg, true);
            try self.emitOp(.op_drop);
            _ = self.stack.pop();
        }

        // Bring leaf, proof, index to stack top for the codegen
        for (0..3) |i| {
            try self.bringToTopOperand(args[i], args);
        }
        // Pop the 3 args -- the codegen consumes them and produces 1 result
        for (0..3) |_| {
            _ = self.stack.pop();
        }

        var bundle = merkle_emitters.buildBuiltinOps(self.allocator, builtin, @intCast(depth_value)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.UnsupportedOperation,
        };
        defer bundle.deinit();

        for (bundle.ops) |op| {
            try self.emitEcStackOp(op);
        }

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// F-0404: the integer literal `name` holds at `current_idx` of the body
    /// being lowered, or null. The last binding of the name before that index
    /// must be that literal, and nothing nested in between may bind the name. A
    /// name bound only outside the body (a parameter, an enclosing scope, the
    /// caller of an inlined helper) has no literal here.
    fn literalIntAt(self: *const LowerCtx, name: []const u8) ?i64 {
        var i = self.current_idx;
        while (i > 0) {
            i -= 1;
            const binding = self.scope_bindings[i];
            if (std.mem.eql(u8, binding.name, name)) {
                return switch (binding.value) {
                    .load_const => |lc| switch (lc.value) {
                        .integer => |n| std.math.cast(i64, n),
                        else => null,
                    },
                    else => null,
                };
            }
            if (bindsNested(binding.value, name)) return null;
        }
        return null;
    }

    // ========================================================================
    // Simple builtin helpers
    // ========================================================================

    fn lowerSimpleUnaryBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, op: Opcode) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        try self.emitOp(op);
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerSimpleBinaryBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, op: Opcode) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        try self.emitOp(op);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    // ========================================================================
    // Specific builtin implementations
    // ========================================================================

    fn lowerCheckSig(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        return self.lowerSimpleBinaryBuiltin(bind_name, args, .op_checksig);
    }

    fn lowerCheckMultiSig(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        // Lower checkMultiSig([sig1..sigN], [pk1..pkM]) to Bitcoin Script.
        //
        // OP_CHECKMULTISIG expects the stack (bottom -> top):
        //   <dummy=OP_0> <sig1> ... <sigN> <N> <pk1> ... <pkM> <M>
        //
        // args[0] and args[1] are bindings produced by array_literal. Those
        // bindings are NOT physical stack slots — their element refs live on
        // the stack-map as individual named bindings. We pull each element to
        // TOS via bringToTop. computeLastUses propagates each element's
        // last-use through the array indirection to THIS binding. Mirrors
        // TS `lowerCheckMultiSig` in `05-stack-lower.ts`.
        if (args.len != 2) return LowerError.InvalidBuiltin;

        const sigs_ref = args[0];
        const pks_ref = args[1];
        const sig_elems = self.array_elements.get(sigs_ref) orelse return LowerError.InvalidBuiltin;
        const pk_elems = self.array_elements.get(pks_ref) orelse return LowerError.InvalidBuiltin;

        // Degenerate thresholds are rejected here, not defended against with
        // extra opcodes — emitting a runtime guard would move bytes for every
        // existing valid contract. Checking in the lowerer (rather than the
        // typechecker) also covers the `--ir` input path, which never runs a
        // typecheck.
        if (sig_elems.len == 0) {
            std.log.warn(
                "checkMultiSig requires at least one signature: the signature array is " ++
                    "empty, which lowers to a 0-of-N check that OP_CHECKMULTISIG accepts " ++
                    "unconditionally (anyone-can-spend)",
                .{},
            );
            return LowerError.DegenerateMultiSigThreshold;
        }
        if (pk_elems.len == 0) {
            std.log.warn(
                "checkMultiSig requires at least one public key: the public key array is empty",
                .{},
            );
            return LowerError.DegenerateMultiSigThreshold;
        }
        if (sig_elems.len > pk_elems.len) {
            std.log.warn(
                "checkMultiSig signature count ({d}) cannot exceed public key count ({d}): " ++
                    "the resulting script is unspendable",
                .{ sig_elems.len, pk_elems.len },
            );
            return LowerError.DegenerateMultiSigThreshold;
        }

        // Dummy OP_0 (historical CHECKMULTISIG off-by-one).
        try self.emitPushInt(0);
        try self.stack.push(self.allocator, null);

        // A ref repeated across the combined element list (e.g. the same
        // pubkey twice) must be copied at every position — see operandConsume.
        const msig_operands = try std.mem.concat(self.allocator, []const u8, &.{ sig_elems, pk_elems });
        defer self.allocator.free(msig_operands);

        // Bring each sig element to TOS in declaration order.
        for (sig_elems) |sig| {
            const consume = self.operandConsume(sig, msig_operands);
            try self.bringToTop(sig, consume);
        }

        // Push nSigs.
        try self.emitPushInt(@intCast(sig_elems.len));
        try self.stack.push(self.allocator, null);

        // Bring each pubkey element to TOS in declaration order.
        for (pk_elems) |pk| {
            const consume = self.operandConsume(pk, msig_operands);
            try self.bringToTop(pk, consume);
        }

        // Push nPKs.
        try self.emitPushInt(@intCast(pk_elems.len));
        try self.stack.push(self.allocator, null);

        // OP_CHECKMULTISIG consumes: dummy + N sigs + nSigs + M pks + nPKs.
        const consumed = 1 + sig_elems.len + 1 + pk_elems.len + 1;
        for (0..consumed) |_| {
            _ = self.stack.pop();
        }

        try self.emitOp(.op_checkmultisig);
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerLen(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        try self.emitOp(.op_size);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerCat(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        return self.lowerSimpleBinaryBuiltin(bind_name, args, .op_cat);
    }

    fn lowerNum2Bin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        return self.lowerSimpleBinaryBuiltin(bind_name, args, .op_num2bin);
    }

    fn lowerWithin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 3) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        try self.bringToTopOperand(args[2], args);
        try self.emitOp(.op_within);
        _ = self.stack.pop();
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerAssertBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        try self.emitOp(.op_verify);
        _ = self.stack.pop();
        _ = bind_name;
    }

    /// `exit(cond)` — the same OP_VERIFY as `assert`, and the same stack model:
    /// OP_VERIFY leaves nothing behind, so no result slot is recorded.
    ///
    /// It used to record a dummy result slot for byte parity with the peer
    /// tiers, which all did the same. That slot has no physical counterpart,
    /// so every later PICK/ROLL addressed the item one below the one it meant
    /// and the trailing OP_NIP removed a real item (F-072). All seven tiers
    /// now drop it together.
    fn lowerExitBuiltin(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        try self.emitOp(.op_verify);
        _ = self.stack.pop();
        _ = bind_name;
    }

    fn lowerSplit(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args); // data
        try self.bringToTopOperand(args[1], args); // position
        try self.emitOp(.op_split);
        // OP_SPLIT consumes data + position and produces left + right.
        // OP_SPLIT leaves [left, right]. `split(data, index)` is single-valued -- it
        // binds the RIGHT half (spec/grammar.md, spec/type-system.md, and all seven
        // typecheckers) -- so the left half is dropped here, exactly as `substr`,
        // `right` and `__array_access` already drop the halves they do not bind.
        //
        // It used to be recorded as an anonymous slot instead. Nothing ever consumed
        // that slot -- it is unnameable, because no surface parser accepts array
        // destructuring -- so every later bringToTop had to step over it and any read
        // after a split resolved to the wrong slot.
        // conformance/split_residue_execution_test.go spends the result.
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_nip);
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// `toByteString(v)` — a type-level cast that emits no opcodes.
    /// The argument is brought to the top of the stack and its slot is renamed
    /// to the binding, exactly as `05-stack-lower.ts` does.
    fn lowerByteStringCast(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// pack(n) is the MINIMAL script-number encoding of n (#320). It is not a
    /// cast: an unlocking argument is spender-chosen and may be padded, so
    /// OP_BIN2NUM normalises it first; OP_SIZE OP_NUM2BIN then yields those bytes.
    fn lowerPack(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        try self.emitOp(.op_bin2num);
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        self.trackDepth();
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// `right(data, n)` — the LAST `n` bytes of `data`.
    /// OP_SWAP OP_SIZE OP_ROT OP_SUB OP_SPLIT OP_NIP, byte-identical to
    /// `05-stack-lower.ts#lowerRight` and its Go / Rust / Python / Ruby peers.
    fn lowerRight(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args); // data
        try self.bringToTopOperand(args[1], args); // length

        // Stack: <data> <len>
        _ = self.stack.pop(); // len
        _ = self.stack.pop(); // data

        try self.emitOp(.op_swap); // <len> <data>
        try self.emitOp(.op_size); // <len> <data> <size>
        try self.emitOp(.op_rot); // <data> <size> <len>
        try self.emitOp(.op_sub); // <data> <size-len>
        try self.emitOp(.op_split); // <left> <right>
        try self.emitOp(.op_nip); // <right>

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerLeft(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args); // data
        try self.bringToTopOperand(args[1], args); // length
        try self.emitOp(.op_split);
        try self.emitOp(.op_drop); // drop right, keep left
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// `__array_access(data, index)`: the unsigned value of the byte of data at
    /// index (F-1420). OP_SPLIT fails when index is negative or past the end,
    /// and the second one when index is the length.
    ///
    ///     OP_SPLIT OP_NIP 1 OP_SPLIT OP_DROP <00> OP_CAT OP_BIN2NUM
    fn lowerArrayAccess(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args); // data
        try self.bringToTopOperand(args[1], args); // index

        // [data, index] -> [left, right]
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);

        // [left, right] -> [right]
        try self.emitOp(.op_nip);
        _ = self.stack.pop();

        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        self.trackDepth();

        // [right, 1] -> [byte, rest] -> [byte]
        try self.emitOp(.op_split);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();

        try self.emitUnsignedBin2Num();
        _ = self.stack.pop();

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerSubstr(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 3) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args); // s
        try self.bringToTopOperand(args[1], args); // start
        try self.emitOp(.op_split);
        try self.emitOp(.op_nip); // drop left, keep right
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        self.trackDepth();

        try self.bringToTopOperand(args[2], args); // length
        try self.emitOp(.op_split);
        try self.emitOp(.op_drop); // drop rest, keep substr
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// Variable-length byte reversal, byte-identical to the other six tiers
    /// (see `compilers/go/codegen/stack.go#lowerReverseBytes`).
    ///
    /// Algorithm: split off the first byte repeatedly and prepend it to an
    /// accumulator, unrolled 520 times (the maximum BSV stack-element size) so
    /// any legal ByteString is fully reversed:
    ///
    ///     OP_0 OP_SWAP                       [result, data]
    ///     520x OP_DUP OP_SIZE OP_NIP         push len(data)
    ///          OP_IF                         while data is non-empty
    ///            OP_1 OP_SPLIT               [result, head, tail]
    ///            OP_SWAP OP_ROT OP_CAT       [tail, head||result]
    ///            OP_SWAP                     [head||result, tail]
    ///          OP_ENDIF
    ///     OP_0 OP_EQUALVERIFY                the remainder must be empty
    ///
    /// This used to emit nothing at all, which made `reverseBytes` a silent
    /// identity in this tier: `assert(reverseBytes(a) === b)` passed exactly
    /// when `a === b`.
    fn lowerReverseBytes(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        _ = self.stack.pop();

        try self.emitPushInt(0);
        try self.emitOp(.op_swap);

        var i: usize = 0;
        while (i < 520) : (i += 1) {
            try self.emitOp(.op_dup);
            try self.emitOp(.op_size);
            try self.emitOp(.op_nip);
            try self.openIfOp();
            try self.emitPushInt(1);
            try self.emitOp(.op_split);
            try self.emitOp(.op_swap);
            try self.emitOp(.op_rot);
            try self.emitOp(.op_cat);
            try self.emitOp(.op_swap);
            try self.closeIfOp();
        }

        // D12 BM-F3: the remainder is empty only when the input fit in the
        // 520 unrolled iterations. It used to be dropped unchecked, so a
        // longer input "reversed" to the reverse of its first 520 bytes and
        // the rest was silently discarded. Fail closed: abort unless empty.
        try self.emitPushInt(0);
        try self.emitOp(.op_equalverify);

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerSafeDivMod(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, final_op: Opcode) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        try self.emitOp(.op_dup);
        try self.emitOp(.op_0notequal);
        try self.emitOp(.op_verify);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(final_op);
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerSafeDiv(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        return self.lowerSafeDivMod(bind_name, args, .op_div);
    }

    fn lowerSafeMod(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        return self.lowerSafeDivMod(bind_name, args, .op_mod);
    }

    fn lowerPow(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        _ = self.stack.pop();
        _ = self.stack.pop();

        // THE DOMAIN IS ENFORCED, NOT DOCUMENTED (R-169, the `pow` half).
        // The 32 rounds below compute base^min(exp, 32). Before this guard an
        // exponent outside 0..32 returned that CLAMPED value with no error,
        // while passes/constant_fold.zig computed the true power for
        // exp <= 256 — so for 33 <= exp <= 256 the fold-ON and fold-OFF
        // scripts accepted mutually exclusive inputs. A negative exponent was
        // a third disagreement: script returned 1, interpreter threw, folder
        // declined. Six bytes per callsite refuse the whole outside.
        try self.emitOp(.op_dup); // base exp exp
        try self.emitPushInt(0); // base exp exp 0
        try self.emitPushInt(pow_exponent_limit + 1); // ... 33
        try self.emitOp(.op_within); // base exp (0<=exp<33)
        try self.emitOp(.op_verify); // base exp

        try self.emitOp(.op_swap);
        try self.emitPushInt(1);
        var iter: u32 = 0;
        while (iter < pow_exponent_limit) : (iter += 1) {
            try self.emitPushInt(2);
            try self.emitOp(.op_pick);
            try self.emitPushInt(iter);
            try self.emitOp(.op_greaterthan);
            try self.openIfOp();
            try self.emitOp(.op_over);
            try self.emitOp(.op_mul);
            try self.closeIfOp();
        }
        try self.emitOp(.op_nip);
        try self.emitOp(.op_nip);

        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerMulDiv(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 3) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        try self.emitOp(.op_mul);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        self.trackDepth();
        try self.bringToTopOperand(args[2], args);
        try self.emitOp(.op_div);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerPercentOf(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_mul);
        try self.emitPushInt(10000);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_div);
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// sqrt(n) — integer square root via Newton's method, 256 rounds.
    ///
    /// Algorithm, identical to the constant folder and the reference
    /// interpreter so that all three agree at every input (R-169):
    ///
    ///     guess = n
    ///     repeat 256 times:
    ///       next  = (guess + n / guess) / 2
    ///       guess = min(guess, next)        // the convergence break
    ///
    /// OP_MIN IS the break. Bitcoin Script has no loops, so the rounds are
    /// unrolled and unconditional; what stops them changing the answer is that
    /// the Newton sequence seeded at guess = n is strictly DECREASING while
    /// guess > isqrt(n) and non-decreasing once guess == isqrt(n). Clamping
    /// each round to the running minimum makes isqrt(n) a fixed point and every
    /// post-convergence round a no-op. Without the clamp the iteration reaches
    /// isqrt(n) and then OSCILLATES between it and isqrt(n)+1, so a fixed round
    /// count returns whichever side the parity lands on — sqrt(8) = 3.
    ///
    /// 256 matches the folder's bound, because seeded at guess = n the iterate
    /// only halves per round until it nears sqrt(n): a correct answer needs
    /// ~log2(n)/2 rounds (20 for 32-bit, 37 for 64-bit, 135 for 256-bit). The
    /// previous 16 was short by an unbounded margin, not a tuning margin —
    /// sqrt(10^12) came out as 15280627.
    ///
    /// DOMAIN: exact for every 0 <= n < 2^497, and both ends are ENFORCED,
    /// because outside them the iteration returns a wrong number rather than
    /// failing:
    ///
    ///     OP_DUP <0> OP_GREATERTHANOREQUAL OP_VERIFY    ; n >= 0
    ///     OP_SIZE <63> OP_LESSTHAN OP_VERIFY            ; n fits in 62 bytes
    ///
    /// A minimally-encoded script number of at most 62 bytes is at most
    /// 2^495 - 1, so the enforced domain is 0 <= n < 2^495. The upper guard is
    /// not theoretical: a 500-byte n ran to completion on the real ScriptVM and
    /// returned a wrong root with no error. A negative n is a fixed point of
    /// the min-clamped recurrence and would come back as n itself, so it is
    /// refused too — the folder declines and the interpreter throws on the same
    /// bound, leaving all three in agreement.
    fn lowerSqrt(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        _ = self.stack.pop();
        // Domain guards; both leave n on the stack.
        try self.emitOp(.op_dup);
        try self.emitPushInt(0);
        try self.emitOp(.op_greaterthanorequal);
        try self.emitOp(.op_verify);
        try self.emitOp(.op_size);
        try self.emitPushInt(63);
        try self.emitOp(.op_lessthan);
        try self.emitOp(.op_verify);

        try self.emitOp(.op_dup);
        try self.openIfOp();
        try self.emitOp(.op_dup);
        var iter: u32 = 0;
        while (iter < 256) : (iter += 1) {
            try self.emitOp(.op_over);
            try self.emitOp(.op_over);
            try self.emitOp(.op_div);
            try self.emitOp(.op_over);
            try self.emitOp(.op_add);
            try self.emitPushInt(2);
            try self.emitOp(.op_div);
            try self.emitOp(.op_min);
        }
        try self.emitOp(.op_nip);
        try self.closeIfOp();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerGcd(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_abs);
        try self.emitOp(.op_swap);
        try self.emitOp(.op_abs);
        try self.emitOp(.op_swap);
        var iter: u32 = 0;
        while (iter < 256) : (iter += 1) {
            try self.emitOp(.op_dup);
            try self.emitOp(.op_0notequal);
            try self.openIfOp();
            try self.emitOp(.op_tuck);
            try self.emitOp(.op_mod);
            try self.closeIfOp();
        }
        // Stack: a b. b != 0 means 256 rounds were not enough, and a is a
        // partial remainder, not the gcd: abort (F-0049).
        try self.emitOp(.op_not);
        try self.emitOp(.op_verify);
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerDivMod(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        // divmod(a, b): returns the quotient (drops the remainder).
        // Mirrors TS / Go / Java / Rust / Python / Ruby:
        //   OP_2DUP  -> a b a b
        //   OP_DIV   -> a b (a/b)
        //   OP_ROT   -> b (a/b) a
        //   OP_ROT   -> (a/b) a b
        //   OP_MOD   -> (a/b) (a%b)
        //   OP_DROP  -> (a/b)
        // The previous Zig implementation used OP_OVER OP_OVER OP_MOD
        // OP_ROT OP_ROT OP_DIV which produced the quotient on top but a
        // different intermediate stack shape, breaking byte-level parity
        // with the other 6 tiers (caught by the math-demo conformance
        // fixture once the divmod method was added).
        if (args.len < 2) return LowerError.InvalidBuiltin;
        // divmod(a, b): returns the quotient (drops the remainder).
        // Mirrors TS / Go / Java / Rust / Python / Ruby:
        //   OP_2DUP  -> a b a b
        //   OP_DIV   -> a b (a/b)
        //   OP_ROT   -> b (a/b) a
        //   OP_ROT   -> (a/b) a b
        //   OP_MOD   -> (a/b) (a%b)
        //   OP_DROP  -> (a/b)
        // The previous Zig implementation used OP_OVER OP_OVER OP_MOD
        // OP_ROT OP_ROT OP_DIV which produced the quotient on top but a
        // different intermediate stack shape, breaking byte-level parity
        // with the other 6 tiers (caught by the math-demo conformance
        // fixture once the divmod method was added).
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_2dup);
        try self.emitOp(.op_div);
        try self.emitOp(.op_rot);
        try self.emitOp(.op_rot);
        try self.emitOp(.op_mod);
        try self.emitOp(.op_drop);
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// log2(n): exact floor(log2(n)) for every n > 0; n <= 0 aborts (N-103,
    /// user decision R86). No iteration cap: the bit length is read off the
    /// minimal Script-number encoding.
    ///
    ///   OP_BIN2NUM                              n        (minimal re-encoding)
    ///   OP_DUP OP_0 OP_GREATERTHAN OP_VERIFY    n        (n <= 0 aborts)
    ///   OP_SIZE OP_1SUB OP_TUCK                 s-1 n s-1
    ///   OP_SPLIT OP_NIP OP_BIN2NUM              s-1 t    (t = top byte, 0..127)
    ///   OP_SWAP OP_8 OP_MUL OP_1SUB             t b      (b = 8(s-1) - 1)
    ///   7 x [OP_OVER <c> OP_GREATERTHANOREQUAL OP_ADD], c = 1,2,4,..,64
    ///   OP_NIP                                  b + #{c : t >= c}
    ///
    /// t = 0 only as the sign-padding byte, where n's bit length is exactly
    /// 8(s-1). Mirrors 05-stack-lower.ts#lowerLog2.
    fn lowerLog2(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        _ = self.stack.pop();
        try self.emitOp(.op_bin2num);
        try self.emitOp(.op_dup);
        try self.emitPushInt(0);
        try self.emitOp(.op_greaterthan);
        try self.emitOp(.op_verify);
        try self.emitOp(.op_size);
        try self.emitOp(.op_1sub);
        try self.emitOp(.op_tuck);
        try self.emitOp(.op_split);
        try self.emitOp(.op_nip);
        try self.emitOp(.op_bin2num);
        try self.emitOp(.op_swap);
        try self.emitPushInt(8);
        try self.emitOp(.op_mul);
        try self.emitOp(.op_1sub);
        for ([_]i64{ 1, 2, 4, 8, 16, 32, 64 }) |c| {
            try self.emitOp(.op_over);
            try self.emitPushInt(c);
            try self.emitOp(.op_greaterthanorequal);
            try self.emitOp(.op_add);
        }
        try self.emitOp(.op_nip);
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerClamp(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 3) return LowerError.InvalidBuiltin;
        try self.bringToTopOperand(args[0], args);
        try self.bringToTopOperand(args[1], args);
        try self.emitOp(.op_max);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        self.trackDepth();
        try self.bringToTopOperand(args[2], args);
        try self.emitOp(.op_min);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerSign(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        _ = self.stack.pop();
        try self.emitOp(.op_dup);
        try self.openIfOp();
        try self.emitOp(.op_dup);
        try self.emitOp(.op_abs);
        try self.emitOp(.op_swap);
        try self.emitOp(.op_div);
        try self.closeIfOp();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    /// Strip the BIP-143 scriptCode varint length prefix.
    ///
    ///     [..., varint || scriptCode]  ->  [..., scriptCode]
    ///
    /// All four varint shapes must be handled; stripping only the 1- and
    /// 3-byte forms corrupts extraction for scripts whose scriptCode exceeds
    /// 65,535 bytes (e.g. embedded BN254 verifiers) and surfaces as
    /// `Invalid OP_SPLIT range` on regtest.
    fn emitStripScriptCodeVarint(self: *LowerCtx) !void {
        // SPLIT 1 -> [..., firstByte, rest]
        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null); // firstByte
        try self.stack.push(self.allocator, null); // rest
        // SWAP -> [..., rest, firstByte]
        try self.emitOp(.op_swap);
        const vt_top = self.stack.pop();
        const vt_next = self.stack.pop();
        try self.stack.push(self.allocator, vt_top);
        try self.stack.push(self.allocator, vt_next);
        // Zero-pad firstByte before BIN2NUM so 0xfd/0xfe/0xff aren't read
        // as negative script numbers.
        try self.emitPushData(&.{0x00});
        try self.stack.push(self.allocator, null);
        // CAT -> [..., rest, firstByte||0x00]
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        // BIN2NUM -> [..., rest, fb_num]
        try self.emitOp(.op_bin2num);

        // IF fb_num < 253: 1-byte varint, drop fb_num.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, self.stack.peekAtDepth(0));
        try self.emitPushInt(253);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_at_1byte_if = try self.stack.clone(self.allocator);
        // THEN: 1-byte varint
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_at_1byte_if;
        sm_at_1byte_if = .{};

        // ELSE: fb_num >= 253. Check 0xfe (5-byte varint) next.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, self.stack.peekAtDepth(0));
        try self.emitPushInt(254);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_numequal);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_at_fe_if = try self.stack.clone(self.allocator);
        // THEN: 5-byte varint (0xfe + 4 bytes LE).
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        try self.emitDropMoreVarintBytes(4);
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_at_fe_if;
        sm_at_fe_if = .{};

        // ELSE: fb_num != 254. Check 0xff (9-byte varint) next.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, self.stack.peekAtDepth(0));
        try self.emitPushInt(255);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_numequal);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_at_ff_if = try self.stack.clone(self.allocator);
        // THEN: 9-byte varint (0xff + 8 bytes LE).
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        try self.emitDropMoreVarintBytes(8);
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_at_ff_if;
        sm_at_ff_if = .{};

        // ELSE: fb_num must be 253 (0xfd) -- 3-byte varint.
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        try self.emitDropMoreVarintBytes(2);
        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
    }

    /// Whether the deployed locking script carries a trailing
    /// `OP_RETURN || state` section at all (R-010).
    ///
    /// NOT the same question as "is the state section empty". A
    /// StatefulSmartContract with zero mutable properties compiles to an
    /// artifact with no state fields, and the SDK's `getLockingScript` appends
    /// neither the separator nor any payload — the deployed script IS the code
    /// part. `fixedStateSectionLength` answers 0 for that shape, which reads as
    /// "a fixed section of length zero" and made clause 8a pin
    /// `SIZE(rest) == 1` for a remainder that is always empty, locking the
    /// contract's funds.
    fn hasStateSection(self: *const LowerCtx) bool {
        for (self.program.properties) |prop| {
            if (!prop.readonly) return true;
        }
        return false;
    }

    /// Byte length of the serialized state section (excluding the OP_RETURN
    /// separator) when every mutable property is fixed-size, and `null`
    /// otherwise. Mirrors the size table in `lowerDeserializeState`; a
    /// ByteString property makes the section variable-length and its exact
    /// length un-pinnable at compile time.
    ///
    /// Only meaningful when `hasStateSection()` is true: with no mutable
    /// properties the sum is vacuously 0, which means "no section", not "an
    /// empty section".
    fn fixedStateSectionLength(self: *const LowerCtx) ?i64 {
        var total: i64 = 0;
        for (self.program.properties) |prop| {
            if (prop.readonly) continue;
            const sz = statePropSize(prop) catch return null;
            if (sz < 0) return null;
            total += sz;
        }
        return total;
    }

    /// Bind the spender-supplied `_codePart` witness to the script that is
    /// actually executing (R-010 / CL-BUG-091).
    ///
    /// `_codePart` is the locking script minus the trailing
    /// `OP_RETURN || state` section. It is pushed by the spender and OP_CAT'd
    /// verbatim as the script prefix of every reconstructed
    /// state-continuation output, so an unauthenticated `_codePart` is a
    /// complete break: the spender picks the script the contract's own funds
    /// move to.
    ///
    /// With the OP_CODESEPARATOR hoisted to offset 1 of the locking script,
    /// the BIP-143 scriptCode carried in the (already tx-bound) preimage is
    ///
    ///     scriptCode = lockingScript[2:] = codePart[2:] || 0x6a || state
    ///
    /// so the whole of `_codePart` is recoverable from it:
    ///
    ///     codePart == 0x61ab || scriptCode[0 : SIZE(codePart)-2]
    ///
    /// plus a pin on the split point, without which a spender could claim a
    /// SHORTER code part whose bytes are a genuine prefix — in the degenerate
    /// case just the two prologue bytes, which turns the continuation output
    /// into a bare OP_RETURN that anyone can spend.
    ///
    /// Consumes nothing: [..., preimage] in, [..., preimage] out, aborting
    /// the script via OP_EQUALVERIFY when the witness does not match.
    fn emitCodePartAuthentication(self: *LowerCtx) !void {
        // 1. Work on a copy — the caller still needs the preimage.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, self.stack.peekAtDepth(0));
        self.trackDepth();

        // 2. Drop the fixed 104-byte BIP-143 header.
        try self.emitPushInt(104);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // 3. Drop the fixed 52-byte tail (amount 8 + nSequence 4 +
        //    hashOutputs 32 + nLocktime 4 + sighashType 4).
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(52);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_sub);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();

        // 4. Strip the length varint. Stack: [..., preimage, scriptCode]
        try self.emitStripScriptCodeVarint();

        // 5. Copy the witness code part up.
        try self.bringToTop("_codePart", false);
        try self.stack.renameAtDepth(self.allocator, 0, null);

        // 6. n = SIZE(codePart) - 2 (the two prologue bytes scriptCode omits).
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);

        // 6a. R-095 — pin SIZE(codePart) itself on the VARIABLE-length-state
        //     path.
        //
        //     Clause 8a pins the split point through the REMAINDER's length,
        //     which only works while the state section is a compile-time
        //     constant. With a ByteString state field it is not, 8a is
        //     skipped, and the only surviving constraint on where the code
        //     part ENDS is 8b's `rest[0] == 0x6a` — which a genuine PREFIX of
        //     the executing script satisfies at any offset whose byte happens
        //     to be 0x6a. The state's length is unknown at compile time; the
        //     CODE's is not, so pin that instead. See the TypeScript tier for
        //     the full argument.
        if (self.hasStateSection() and self.fixedStateSectionLength() == null) {
            // delta/exact are refined by pinCodePartLength once every method
            // has been lowered; the defaults are the sound ones (exact=false
            // makes the emitter record a deploy-time `codePartLenSlots` entry,
            // N-051).
            try self.emit(.{ .verify_code_part_len = .{ .delta = 0, .exact = false } });
        }

        try self.emitPushInt(2);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_sub);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // 7. Reorder to [..., codePart, scriptCode, n].
        try self.emitOp(.op_rot);
        const rotated = self.stack.peekAtDepth(2);
        try self.stack.removeAtDepth(self.allocator, 2);
        try self.stack.push(self.allocator, rotated);
        try self.emitOp(.op_swap);
        {
            const top = self.stack.pop();
            const next = self.stack.pop();
            try self.stack.push(self.allocator, top);
            try self.stack.push(self.allocator, next);
        }

        // 8. Split scriptCode at n into the claimed code tail and the rest.
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);

        // 8a. Pin the split point. R-010: with no mutable properties there is
        //     no state section and no separator — the deployed script is
        //     exactly the code part, so the remainder must be EMPTY.
        const has_state = self.hasStateSection();
        const fixed_state_len: ?i64 = if (has_state) self.fixedStateSectionLength() else 0;
        if (fixed_state_len) |len| {
            const rest_len: i64 = if (has_state) 1 + len else 0;
            try self.emitOp(.op_size);
            try self.stack.push(self.allocator, null);
            try self.emitPushInt(rest_len);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_numequalverify);
            _ = self.stack.pop();
            _ = self.stack.pop();
        }
        // 8b. When a state section exists, the byte immediately after the code
        //     part must be the OP_RETURN separator. With no state section
        //     clause 8a has already pinned the remainder to zero bytes, which
        //     is strictly stronger than any byte test.
        if (has_state) {
            try self.emitPushInt(1);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_split);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_drop);
            _ = self.stack.pop();
            try self.emitPushData(&.{0x6a});
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_equalverify);
            _ = self.stack.pop();
            _ = self.stack.pop();
        } else {
            // Clause 8a consumed the remainder's SIZE but not the remainder;
            // with 8b skipped it is dead and must still be dropped so the stack
            // shape matches the state-bearing path.
            try self.emitOp(.op_drop);
            _ = self.stack.pop();
        }

        // 9. Prepend the two prologue bytes (OP_NOP, OP_CODESEPARATOR).
        try self.emitPushData(&.{ 0x61, 0xab });
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        {
            const top = self.stack.pop();
            const next = self.stack.pop();
            try self.stack.push(self.allocator, top);
            try self.stack.push(self.allocator, next);
        }
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // 10. Byte-for-byte or the script dies here.
        try self.emitOp(.op_equalverify);
        _ = self.stack.pop();
        _ = self.stack.pop();
        self.trackDepth();
    }

    fn lowerCheckPreimage(self: *LowerCtx, bind_name: []const u8, args: []const []const u8, sighash_flag: i32, binding_variant_all: bool) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        // OP_PUSH_TX: verify the pushed BIP-143 sighash preimage is bound to the
        // current spending transaction. The signature is DERIVED FROM THE PREIMAGE
        // ON CHAIN (Optimal OP_PUSH_TX): s = (hash256(preimage) + r)*k⁻¹ mod n, with
        // fixed nonce k and privkey d=1 (pubkey = G). OP_CHECKSIG(sig, G) then passes
        // iff hash256(preimage) equals the node's real tx sighash — closing BUG-100.
        // The unlocking script pushes ONLY <preimage> (no witness signature).
        // See emitCheckPreimageBinding for the construction.

        // R-010 / CL-BUG-091: where a `_codePart` witness exists ANYWHERE in
        // this contract, NO separator is emitted here. It used to sit at each
        // method's entry, so the BIP-143 scriptCode covered only the code
        // AFTER it — leaving the dispatch preamble and every preceding method
        // body invisible to the running script, and those are exactly the
        // bytes the spender-supplied `_codePart` claims to reproduce. The
        // emitter instead places one at offset 1 of the locking script (see
        // emitCodeSeparatorPrologue in emit.zig).
        if (!self.script_level_code_separator) {
            // No `_codePart` anywhere in this contract, so nothing needs
            // authenticating: keep the pre-R-010 layout — a separator right
            // here, at the method's entry, which keeps scriptCode (and the
            // preimage) small. Hoisting it would also move it ahead of any
            // user `checkSig` in a stateless contract, whose signature
            // packages/runar-sdk produces over the FULL locking script.
            try self.emitOp(.op_codeseparator);
        }

        // Bring the preimage to the top (kept for field extractors below).
        try self.bringToTopAuto(args[0]);

        // Derive + verify the signature on-chain (single opaque raw_bytes blob).
        // For the default ALL|FORKID (sighash_flag 0/0x41) the blob is
        // byte-identical to the pinned cross-tier constant; issue #123 lets a
        // method declare a different mode, which only changes the appended
        // sighash flag byte. Net stack effect is zero.
        try self.emitCheckPreimageBinding(sighash_flag, binding_variant_all);

        // R-010: the preimage is now proven to be THIS transaction's preimage,
        // so its scriptCode field is authentic. Pin the spender-supplied
        // `_codePart` to it before any continuation output is built from it.
        if (self.stack.findDepth("_codePart") != null) {
            try self.emitCodePartAuthentication();
        }

        // Preimage remains on top. Rename for field extractors.
        try self.stack.renameAtDepth(self.allocator, 0, bind_name);
        self.trackDepth();
    }

    /// Emit the on-chain preimage binding (BUG-100 fix) as one opaque raw_bytes
    /// op. Net stack effect is 0 (preimage in → preimage out), declared as
    /// in=1/out=1 so the static analyzer keeps the depth consistent and the
    /// peephole optimizer treats it as a hard barrier. The construction is the
    /// canonical output of the TypeScript reference, byte-identical across all
    /// seven tiers (guarded by the cross-tier conformance suite).
    fn emitCheckPreimageBinding(self: *LowerCtx, sighash_flag: i32, binding_variant_all: bool) !void {
        // The frozen binding hex pushes SIGHASH_ALL|FORKID (0x41) as the DER
        // signature's appended sighash byte via the single `0141` push
        // immediately before the fixed G-pubkey tail. Issue #123 lets a method
        // declare a different mode, which only changes that one appended flag
        // byte — byte-for-byte matching the TS reference's
        // emitCheckPreimageBinding(flag). All valid (FORKID-required) sighash
        // flags (0x41/0x42/0x43/0xc1/0xc2/0xc3) minimal-push as OP_DATA_1 + flag.
        var flag: i32 = sighash_flag;
        if (flag == 0) flag = 0x41;

        // Ports #170: `@bindingVariant all` selects the compact blob; it ends
        // with the same flag push + pubkey tail as the default.
        const base_hex: []const u8 = if (binding_variant_all) check_preimage_binding_all_hex else check_preimage_binding_hex;
        var owned_hex: ?[]u8 = null;
        defer if (owned_hex) |h| self.allocator.free(h);
        const hex: []const u8 = if (flag == 0x41) base_hex else blk: {
            const suffix = "0141" ++ check_preimage_sighash_tail;
            if (!std.mem.endsWith(u8, base_hex, suffix)) {
                return LowerError.UnsupportedOperation;
            }
            const prefix = base_hex[0 .. base_hex.len - suffix.len];
            const new_hex = try std.fmt.allocPrint(self.allocator, "{s}01{x:0>2}{s}", .{
                prefix,
                @as(u8, @intCast(flag & 0xff)),
                check_preimage_sighash_tail,
            });
            owned_hex = new_hex;
            break :blk new_hex;
        };

        const decoded = try self.allocator.alloc(u8, hex.len / 2);
        _ = std.fmt.hexToBytes(decoded, hex) catch {
            self.allocator.free(decoded);
            return LowerError.UnsupportedOperation;
        };
        // Track the buffer so it gets freed when the program is deinit'd.
        try self.owned_push_data.append(self.allocator, decoded);
        try self.emit(.{ .raw_bytes = .{ .bytes = decoded, .in_arity = 1, .out_arity = 1 } });
    }

    fn lowerDeserializeState(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        _ = bind_name;

        // Collect mutable state properties and their sizes
        var state_props = std.ArrayListUnmanaged(types.ANFProperty).empty;
        defer state_props.deinit(self.allocator);
        var prop_sizes = std.ArrayListUnmanaged(i64).empty;
        defer prop_sizes.deinit(self.allocator);
        var has_variable_length = false;
        for (self.program.properties) |prop| {
            if (prop.readonly) continue;
            try state_props.append(self.allocator, prop);
            const sz = try statePropSize(prop);
            try prop_sizes.append(self.allocator, sz);
            if (sz < 0) has_variable_length = true;
        }
        if (state_props.items.len == 0) return;

        try self.bringToTopAuto(args[0]);

        // 1. Skip first 104 bytes (header), drop prefix
        try self.emitPushInt(104);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // 2. Drop tail 44 bytes
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(44);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_sub);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();

        // 3. Drop amount (last 8 bytes)
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(8);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_sub);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();

        if (!has_variable_length) {
            // All fields fixed-size -- existing code path (backward compatible)
            var state_len: i64 = 0;
            for (prop_sizes.items) |sz| state_len += sz;

            // 4. Extract last stateLen bytes (the state section)
            try self.emitOp(.op_size);
            try self.stack.push(self.allocator, null);
            try self.emitPushInt(state_len);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_sub);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_split);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_nip);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);

            // 5. Split fixed-size state fields
            try self.splitFixedStateFields(state_props.items, prop_sizes.items);
        } else if (self.stack.findDepth("_codePart") == null) {
            // Variable-length state but _codePart not available (terminal method).
            // Skip deserialization -- the method body doesn't use mutable state.
            try self.emitOp(.op_drop);
            _ = self.stack.pop();
        } else {
            // Variable-length path: strip varint, use _codePart to find state.
            //
            // BIP-143 scriptCode is prefixed by a Bitcoin varint:
            //   length < 0xfd:        1 byte (length itself)
            //   length <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
            //   length <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
            //   otherwise:            0xff + 8 bytes LE                (9 bytes)
            //
            // We must support all four shapes, otherwise scripts whose
            // scriptCode exceeds 65,535 bytes (e.g. embedded BN254 verifiers)
            // silently strip too few varint bytes and corrupt the subsequent
            // state-extraction OP_SPLITs.

            try self.emitStripScriptCodeVarint();

            // Compute skip = SIZE(_codePart) - codeSepIdx
            // PICK _codePart (non-consuming)
            try self.bringToTop("_codePart", false);
            // SIZE -> [..., scriptCode, _codePart_copy, size(_codePart)]
            try self.emitOp(.op_size);
            try self.stack.push(self.allocator, null);
            // NIP -> [..., scriptCode, size(_codePart)]
            try self.emitOp(.op_nip);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
            // push_codesep_index -> [..., scriptCode, size(_codePart), codeSepIdx]
            try self.emit(.{ .push_codesep_index = {} });
            try self.stack.push(self.allocator, null);
            // SUB -> [..., scriptCode, skip]
            try self.emitOp(.op_sub);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);

            // Split scriptCode at skip to get state
            // SPLIT -> [..., codePart, state]
            try self.emitOp(.op_split);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
            try self.stack.push(self.allocator, null);
            // NIP -> [..., state]
            try self.emitOp(.op_nip);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);

            // Parse state fields left-to-right
            try self.parseVariableLengthStateFields(state_props.items, prop_sizes.items);
        }
        self.trackDepth();
    }

    fn lowerBuildChangeOutput(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;
        try self.emitPushData(&stateful_templates.p2pkh_prefix_with_len);
        try self.stack.push(self.allocator, null);
        try self.bringToTopOperand(args[0], args);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitPushData(&stateful_templates.p2pkh_suffix);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.bringToTopOperand(args[1], args);
        try self.emitPushInt(8);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const amount = self.stack.pop();
        const script = self.stack.pop();
        try self.stack.push(self.allocator, amount);
        try self.stack.push(self.allocator, script);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerGetStateScript(self: *LowerCtx, bind_name: []const u8) !void {
        var state_prop_count: usize = 0;
        for (self.program.properties) |prop| {
            if (!prop.readonly) state_prop_count += 1;
        }

        if (state_prop_count == 0) {
            try self.emitPushData("");
            try self.stack.push(self.allocator, bind_name);
            self.trackDepth();
            return;
        }

        // F-0048: a slot is consumed only when nothing after this call reads
        // the property. That always holds for the auto-injected continuation
        // (the last reader), so its bytes are unchanged; a user call followed
        // by a read copies, or every later read fell back to the deploy-time
        // placeholder and the continuation to a literal 0.
        const consumable: ?NameSet = if (self.current_binding) |b| self.gssMap().get(b) else null;
        var first = true;
        for (self.program.properties) |prop| {
            if (prop.readonly) continue;

            if (self.stack.findDepth(prop.name) != null) {
                const consume = if (consumable) |c| c.contains(prop.name) else false;
                try self.bringToTop(prop.name, consume);
            } else if (prop.initial_value) |iv| {
                switch (iv) {
                    .boolean => |b| try self.emitPushBool(b),
                    .integer => |n| try self.emitPushConstInteger(n),
                    .big_integer => |s| try self.emitPushBigIntDecimal(s),
                    .string => |s| try self.emitPushData(s),
                }
                try self.stack.push(self.allocator, null);
            } else {
                try self.emitPushInt(0);
                try self.stack.push(self.allocator, null);
            }

            // N-045: a fixed-width byte value must have its declared width.
            try self.emitFixedWidthCheck(prop.type_info);

            if (isNumericStateType(prop.type_info)) {
                const width: i64 = if (prop.type_info == .boolean) 1 else 8;
                try self.emitPushInt(width);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_num2bin);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
            } else if (isVariableLengthStateType(prop.type_info)) {
                // Prepend push-data length prefix (matching SDK format)
                try self.emitPushDataEncode();
            }
            // Fixed-width byte types (PubKey, Addr, Ripemd160, Sha256, Point,
            // P256Point, P384Point) are already byte sequences and used as-is.

            if (!first) {
                try self.emitOp(.op_cat);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
            }
            first = false;
        }

        try self.stack.renameAtDepth(self.allocator, 0, bind_name);
        self.trackDepth();
    }

    /// Returns true if the type is serialized as a fixed-size big-endian numeric
    /// value via OP_NUM2BIN (and deserialized via OP_BIN2NUM). Covers bigint,
    /// boolean and the Rabin primitives (treated as 8-byte scalars on the wire).
    fn isNumericStateType(t: types.RunarType) bool {
        return switch (t) {
            .bigint, .boolean, .rabin_sig, .rabin_pub_key => true,
            else => false,
        };
    }

    /// Returns true if the type has no fixed wire length and must be serialized
    /// with a push-data length prefix (ByteString, Sig, SigHashPreimage).
    fn isVariableLengthStateType(t: types.RunarType) bool {
        return switch (t) {
            .byte_string, .sig, .sig_hash_preimage => true,
            else => false,
        };
    }

    /// N-045: declared byte width of a fixed-width byte type, or 0 for every
    /// other type. MUST match statePropSize (the reader's table) and the
    /// shared STATE_FIELD_WIDTHS table. Also the width table of the
    /// #180 / #213 parameter entry gate.
    fn fixedWidthStateBytes(t: types.RunarType) i64 {
        return switch (t) {
            .pub_key => 33,
            .addr, .ripemd160 => 20,
            .sha256 => 32,
            .point, .p256_point => 64,
            .p384_point => 96,
            else => 0,
        };
    }

    /// Assert that the value on top of the stack has exactly the declared
    /// width of its fixed-width type (Sha256, PubKey, Addr, Ripemd160, Point,
    /// P256Point, P384Point):
    ///
    ///   [..., value] OP_SIZE <width> OP_NUMEQUALVERIFY -> [..., value]
    ///
    /// No-op for every other type. Two callers:
    ///
    /// - N-045, state writes: before a fixed-width state value is committed
    ///   to a continuation. The writer copies these values as they are and the
    ///   next spend's reader slices each at its declared width, so a
    ///   wrong-width value shifts every later field.
    /// - #180 / #213, public-method parameters: `emitFixedWidthParamGate`, at
    ///   method entry (this includes the compiler-injected `_changePKH`).
    fn emitFixedWidthCheck(self: *LowerCtx, t: types.RunarType) !void {
        const width = fixedWidthStateBytes(t);
        if (width == 0) return;
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(width);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_numequalverify);
        _ = self.stack.pop();
        _ = self.stack.pop();
    }

    /// Size in bytes of a state property on the wire, or -1 for variable-length
    /// fields that carry a push-data length prefix.
    ///
    /// Covers all 14 validator-permitted property types. Keep in sync with
    /// lowerGetStateScript, splitFixedStateFields, parseVariableLengthStateFields,
    /// and lowerAddOutput — all of which dispatch on the same type set.
    fn statePropSize(prop: types.ANFProperty) LowerError!i64 {
        return switch (prop.type_info) {
            .bigint, .rabin_sig, .rabin_pub_key => 8,
            .boolean => 1,
            .addr, .ripemd160 => 20,
            .sha256 => 32,
            .pub_key => 33,
            .point, .p256_point => 64,
            .p384_point => 96,
            .byte_string, .sig, .sig_hash_preimage => -1,
            else => LowerError.UnsupportedOperation,
        };
    }

    /// Emit opcodes to encode a ByteString value on top of the stack with a
    /// Bitcoin Script push-data length prefix.
    ///
    /// Expects stack: [..., bs_value]
    /// Leaves stack:  [..., pushdata_encoded_value]
    fn emitPushDataEncode(self: *LowerCtx) !void {
        // OP_SIZE -> [..., bs_value, size]
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        // OP_DUP -> [..., bs_value, size, size]
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        // push 76 -> [..., bs_value, size, size, 76]
        try self.emitPushInt(76);
        try self.stack.push(self.allocator, null);
        // OP_LESSTHAN -> [..., bs_value, size, (size<76)]
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // OP_IF
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        // Save stack state: [..., bs_value, size]
        var sm_after_outer_if = try self.stack.clone(self.allocator);

        // THEN: len <= 75
        // NUM2BIN(size, 2) -> [..., bs_value, size_2bytes]
        try self.emitPushInt(2);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        // SPLIT 1 -> [..., bs_value, len_byte, padding]
        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        // DROP padding -> [..., bs_value, len_byte]
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        // SWAP -> [..., len_byte, bs_value]
        try self.emitOp(.op_swap);
        _ = self.stack.pop();
        _ = self.stack.pop();
        // CAT -> [..., len_byte || bs_value]
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);
        // Save end target state
        var sm_end_target = try self.stack.clone(self.allocator);

        // OP_ELSE
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_after_outer_if;
        sm_after_outer_if = .{};

        // DUP size -> [..., bs_value, size, size]
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        // push 256 -> [..., bs_value, size, size, 256]
        try self.emitPushInt(256);
        try self.stack.push(self.allocator, null);
        // OP_LESSTHAN -> [..., bs_value, size, (size<256)]
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // OP_IF
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_after_inner_if = try self.stack.clone(self.allocator);

        // THEN: 76-255 -> 0x4c + 1-byte length
        try self.emitPushInt(2);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        // push 0x4c
        try self.emitPushData(&.{0x4c});
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const t1_top = self.stack.pop();
        const t1_next = self.stack.pop();
        try self.stack.push(self.allocator, t1_top);
        try self.stack.push(self.allocator, t1_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const t2_top = self.stack.pop();
        const t2_next = self.stack.pop();
        try self.stack.push(self.allocator, t2_top);
        try self.stack.push(self.allocator, t2_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);

        // OP_ELSE
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_after_inner_if;
        sm_after_inner_if = .{};

        // ELSE: >= 256
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(65536);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // OP_IF
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_after_pd4_if = try self.stack.clone(self.allocator);

        // THEN: 256-65535 -> 0x4d + 2-byte LE length
        try self.emitPushInt(4);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(2);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        // push 0x4d
        try self.emitPushData(&.{0x4d});
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const t3_top = self.stack.pop();
        const t3_next = self.stack.pop();
        try self.stack.push(self.allocator, t3_top);
        try self.stack.push(self.allocator, t3_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const t4_top = self.stack.pop();
        const t4_next = self.stack.pop();
        try self.stack.push(self.allocator, t4_top);
        try self.stack.push(self.allocator, t4_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);

        // OP_ELSE
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_after_pd4_if;
        sm_after_pd4_if = .{};

        // ELSE: >= 65536 -> 0x4e + 4-byte LE length (N-044: this arm was
        // missing, so the length was silently truncated mod 65536).
        // NUM2BIN 5 + SPLIT 4 gives the unsigned 4-byte LE length.
        try self.emitPushInt(5);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(4);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        // push 0x4e
        try self.emitPushData(&.{0x4e});
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const t5_top = self.stack.pop();
        const t5_next = self.stack.pop();
        try self.stack.push(self.allocator, t5_top);
        try self.stack.push(self.allocator, t5_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const t6_top = self.stack.pop();
        const t6_next = self.stack.pop();
        try self.stack.push(self.allocator, t6_top);
        try self.stack.push(self.allocator, t6_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);

        // OP_ENDIF x3
        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
        self.stack.deinit(self.allocator);
        self.stack = sm_end_target;
        sm_end_target = .{};
    }

    /// Emit opcodes to decode a push-data encoded ByteString from the state
    /// bytes on top of the stack.
    ///
    /// Expects stack: [..., state_bytes]
    /// Leaves stack:  [..., data, remaining_state]
    ///
    /// Accepts exactly the headers `emitPushDataEncode` writes: < 76 (the
    /// header is the length), 0x4c (1-byte length), 0x4d (2-byte LE), 0x4e
    /// (4-byte LE); any other header fails the script. The header and every
    /// length are read UNSIGNED (`emitUnsignedBin2Num`) -- bare OP_BIN2NUM
    /// read 0x80 as 0 and 0x81..0xff as negative (N-044).
    fn emitPushDataDecode(self: *LowerCtx) !void {
        // Split first byte
        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null); // header
        try self.stack.push(self.allocator, null); // rest
        // SWAP -> [..., rest, header]
        try self.emitOp(.op_swap);
        const sw1_top = self.stack.pop();
        const sw1_next = self.stack.pop();
        try self.stack.push(self.allocator, sw1_top);
        try self.stack.push(self.allocator, sw1_next);
        // unsigned BIN2NUM -> [..., rest, hb]
        try self.emitUnsignedBin2Num();
        // DUP push 76 LESSTHAN -> [..., rest, hb, (hb<76)]
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(76);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        // OP_IF
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_after_outer_if = try self.stack.clone(self.allocator);

        // THEN: hb < 76 -> hb IS the length
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null); // data
        try self.stack.push(self.allocator, null); // remaining
        var sm_end_target = try self.stack.clone(self.allocator);

        // OP_ELSE
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_after_outer_if;
        sm_after_outer_if = .{};
        // ELSE: map the header to its length width (1, 2 or 4).
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(76);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_numequal);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_after_pd1_if = try self.stack.clone(self.allocator);
        // 0x4c -> width 1
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        try self.emitPushInt(1);
        try self.stack.push(self.allocator, null);
        var sm_width = try self.stack.clone(self.allocator);

        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_after_pd1_if;
        sm_after_pd1_if = .{};
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(77);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_numequal);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_after_pd2_if = try self.stack.clone(self.allocator);
        // 0x4d -> width 2
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        try self.emitPushInt(2);
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_after_pd2_if;
        sm_after_pd2_if = .{};
        // 0x4e -> width 4; any other header fails the script
        try self.emitPushInt(78);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_numequalverify);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitPushInt(4);
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
        self.stack.deinit(self.allocator);
        self.stack = sm_width;
        sm_width = .{};
        // [..., rest, width] SPLIT -> [..., len_bytes, rest2]
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        // SWAP -> [..., rest2, len_bytes]
        try self.emitOp(.op_swap);
        const sw2_top = self.stack.pop();
        const sw2_next = self.stack.pop();
        try self.stack.push(self.allocator, sw2_top);
        try self.stack.push(self.allocator, sw2_next);
        // unsigned BIN2NUM -> [..., rest2, len]
        try self.emitUnsignedBin2Num();
        // SPLIT -> [..., data, remaining]
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);

        // OP_ENDIF (outer)
        try self.emitOp(.op_endif);
        self.stack.deinit(self.allocator);
        self.stack = sm_end_target;
        sm_end_target = .{};
    }

    /// Fail the script unless the value on top (the rest of the state section
    /// after the last field) is empty, and pop it: the last state field must
    /// consume the state section exactly (N-044).
    fn emitAssertStateConsumed(self: *LowerCtx) !void {
        try self.emitPushInt(0);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_equalverify);
        _ = self.stack.pop();
        _ = self.stack.pop();
    }

    /// Split fixed-size state bytes into individual properties.
    fn splitFixedStateFields(self: *LowerCtx, state_props: []const types.ANFProperty, prop_sizes: []const i64) !void {
        if (state_props.len == 1) {
            const prop = state_props[0];
            if (isNumericStateType(prop.type_info)) try self.emitOp(.op_bin2num);
            try self.stack.renameAtDepth(self.allocator, 0, prop.name);
        } else {
            for (state_props, 0..) |prop, i| {
                const sz = prop_sizes[i];
                if (i < state_props.len - 1) {
                    try self.emitPushInt(sz);
                    try self.stack.push(self.allocator, null);
                    try self.emitOp(.op_split);
                    _ = self.stack.pop();
                    _ = self.stack.pop();
                    try self.stack.push(self.allocator, null);
                    try self.stack.push(self.allocator, null);

                    try self.emitOp(.op_swap);
                    const rest = self.stack.pop();
                    const prop_bytes = self.stack.pop();
                    try self.stack.push(self.allocator, rest);
                    try self.stack.push(self.allocator, prop_bytes);

                    if (isNumericStateType(prop.type_info)) try self.emitOp(.op_bin2num);

                    try self.emitOp(.op_swap);
                    const prop_value = self.stack.pop();
                    const remainder = self.stack.pop();
                    try self.stack.push(self.allocator, prop_value);
                    try self.stack.push(self.allocator, remainder);
                    try self.stack.renameAtDepth(self.allocator, 1, prop.name);
                } else {
                    if (isNumericStateType(prop.type_info)) try self.emitOp(.op_bin2num);
                    try self.stack.renameAtDepth(self.allocator, 0, prop.name);
                }
            }
        }
    }

    /// Parse state fields left-to-right, handling variable-length fields
    /// (ByteString, Sig, SigHashPreimage) that carry a push-data length prefix.
    fn parseVariableLengthStateFields(self: *LowerCtx, state_props: []const types.ANFProperty, prop_sizes: []const i64) !void {
        if (state_props.len == 1) {
            const prop = state_props[0];
            if (isVariableLengthStateType(prop.type_info)) {
                // Single variable-length field: decode push-data prefix; the
                // remainder must be empty (N-044).
                try self.emitPushDataDecode(); // [..., data, remaining]
                try self.emitAssertStateConsumed(); // [..., data]
            } else if (isNumericStateType(prop.type_info)) {
                try self.emitOp(.op_bin2num);
            }
            try self.stack.renameAtDepth(self.allocator, 0, prop.name);
        } else {
            for (state_props, 0..) |prop, i| {
                if (i < state_props.len - 1) {
                    if (isVariableLengthStateType(prop.type_info)) {
                        // Variable-length: decode push-data prefix, extract data
                        try self.emitPushDataDecode(); // [..., data, rest]
                        _ = self.stack.pop();
                        _ = self.stack.pop();
                        try self.stack.push(self.allocator, prop.name);
                        try self.stack.push(self.allocator, null); // rest on top
                    } else {
                        try self.emitPushInt(prop_sizes[i]);
                        try self.stack.push(self.allocator, null);
                        try self.emitOp(.op_split);
                        _ = self.stack.pop();
                        _ = self.stack.pop();
                        try self.stack.push(self.allocator, null);
                        try self.stack.push(self.allocator, null);
                        try self.emitOp(.op_swap);
                        const sw_top = self.stack.pop();
                        const sw_next = self.stack.pop();
                        try self.stack.push(self.allocator, sw_top);
                        try self.stack.push(self.allocator, sw_next);
                        if (isNumericStateType(prop.type_info)) try self.emitOp(.op_bin2num);
                        try self.emitOp(.op_swap);
                        const prop_val = self.stack.pop();
                        const rest_val = self.stack.pop();
                        try self.stack.push(self.allocator, prop_val);
                        try self.stack.push(self.allocator, rest_val);
                        try self.stack.renameAtDepth(self.allocator, 1, prop.name);
                    }
                } else {
                    // Last field: it must consume the state section exactly (N-044).
                    if (isVariableLengthStateType(prop.type_info)) {
                        try self.emitPushDataDecode(); // [..., data, remaining]
                        try self.emitAssertStateConsumed(); // [..., data]
                    } else {
                        try self.emitPushInt(prop_sizes[i]);
                        try self.stack.push(self.allocator, null);
                        try self.emitOp(.op_split);
                        _ = self.stack.pop();
                        _ = self.stack.pop();
                        try self.stack.push(self.allocator, null);
                        try self.stack.push(self.allocator, null);
                        try self.emitAssertStateConsumed(); // [..., field]
                        if (isNumericStateType(prop.type_info)) try self.emitOp(.op_bin2num);
                    }
                    try self.stack.renameAtDepth(self.allocator, 0, prop.name);
                }
            }
        }
    }

    fn lowerComputeStateOutput(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 3) return LowerError.InvalidBuiltin;

        try self.bringToTopOperand(args[0], args);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();

        try self.bringToTopOperand(args[2], args);
        try self.emitPushInt(8);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_toaltstack);
        _ = self.stack.pop();

        try self.bringToTopOperand(args[1], args);
        try self.bringToTop("_codePart", false);

        // F-0052: the separator only when there is a state section (as
        // lowerAddOutput, R-010).
        if (self.hasStateSection()) {
            try self.emitPushData(&stateful_templates.op_return_byte);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_cat);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
        }

        try self.emitOp(.op_swap);
        const code_part_with_op_return = self.stack.pop();
        const state_bytes = self.stack.pop();
        try self.stack.push(self.allocator, code_part_with_op_return);
        try self.stack.push(self.allocator, state_bytes);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitVarintEncoding();

        try self.emitOp(.op_swap);
        const varint = self.stack.pop();
        const script = self.stack.pop();
        try self.stack.push(self.allocator, varint);
        try self.stack.push(self.allocator, script);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_fromaltstack);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const script_with_len = self.stack.pop();
        const new_amount = self.stack.pop();
        try self.stack.push(self.allocator, new_amount);
        try self.stack.push(self.allocator, script_with_len);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerComputeStateOutputHash(self: *LowerCtx, bind_name: []const u8, args: []const []const u8) !void {
        if (args.len < 2) return LowerError.InvalidBuiltin;

        try self.bringToTopOperand(args[1], args);
        try self.bringToTopOperand(args[0], args);

        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(52);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_sub);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(8);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();

        try self.emitOp(.op_toaltstack);
        _ = self.stack.pop();

        try self.bringToTop("_codePart", false);
        // F-0052: the separator only when there is a state section (as
        // lowerAddOutput, R-010).
        if (self.hasStateSection()) {
            try self.emitPushData(&stateful_templates.op_return_byte);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_cat);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
        }

        try self.emitSwapTracked();
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitVarintEncoding();

        try self.emitSwapTracked();
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_fromaltstack);
        try self.stack.push(self.allocator, null);
        try self.emitSwapTracked();
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);

        try self.emitOp(.op_hash256);
        try self.stack.renameAtDepth(self.allocator, 0, bind_name);
        self.trackDepth();
    }

    fn lowerExtractor(self: *LowerCtx, bind_name: []const u8, id: BuiltinId, args: []const []const u8) !void {
        if (args.len < 1) return LowerError.InvalidBuiltin;
        try self.bringToTopAuto(args[0]);
        _ = self.stack.pop();

        switch (id) {
            .extractHashPrevouts => {
                try self.emitPushInt(4);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_nip);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(32);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_drop);
                _ = self.stack.pop();
            },
            .extractOutpoint => {
                try self.emitPushInt(68);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_nip);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(36);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_drop);
                _ = self.stack.pop();
            },
            .extractLocktime => {
                try self.emitOp(.op_size);
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(8);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_sub);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_nip);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(4);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_drop);
                _ = self.stack.pop();
                try self.emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
            },
            .extractSigHashType => {
                // End-relative: last 4 bytes -> number.
                // OP_SIZE 4 OP_SUB OP_SPLIT OP_NIP OP_BIN2NUM (matches TS
                // 05-stack-lower extractSigHashType).
                try self.emitOp(.op_size);
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(4);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_sub);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_nip);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
            },
            .extractOutputHash => {
                try self.emitOp(.op_size);
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(40);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_sub);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_nip);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(32);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_drop);
                _ = self.stack.pop();
            },
            // R-069: the seven extractors the Zig tier used to reject.
            // Each mirrors `05-stack-lower.ts#lowerExtractor` opcode for
            // opcode; the peer tiers' bytes are the contract, not merely a
            // semantically equivalent slice.
            .extractVersion => {
                // nVersion is the LEADING 4 bytes:
                // <4> OP_SPLIT OP_DROP OP_BIN2NUM
                try self.emitLeadingExtract(4, false);
                try self.emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
            },
            .extractHashSequence => {
                // Skip 4 + 32, take 32.
                try self.emitAbsoluteExtract(36, 32, false);
            },
            .extractInputIndex => {
                // The outpoint's vout field: 4 bytes at absolute offset 100.
                try self.emitAbsoluteExtract(100, 4, true);
            },
            .extractAmount => {
                // amount(8) sits 52 bytes from the end
                // (8 + nSequence 4 + hashOutputs 32 + nLocktime 4 + sighashType 4).
                try self.emitTrailingExtract(52, 8, true);
            },
            .extractSequence => {
                // nSequence(4) sits 44 bytes from the end.
                try self.emitTrailingExtract(44, 4, false);
                try self.emitUnsignedBin2Num(); // UNSIGNED 32-bit wire field (W1)
            },
            .extractOutputs => {
                // Alias of extractOutputHash: hashOutputs(32), 40 bytes from the end.
                try self.emitTrailingExtract(40, 32, false);
            },
            .extractScriptCode => {
                // Variable-length field at absolute offset 104, ending 52
                // bytes before the end of the preimage.
                try self.emitPushInt(104);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_nip);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_size);
                try self.stack.push(self.allocator, null);
                try self.emitPushInt(52);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_sub);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_split);
                _ = self.stack.pop();
                _ = self.stack.pop();
                try self.stack.push(self.allocator, null);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_drop);
                _ = self.stack.pop();
            },
            else => return LowerError.InvalidBuiltin,
        }

        try self.stack.renameAtDepth(self.allocator, 0, bind_name);
        self.trackDepth();
    }

    /// Convert the 4-byte little-endian field on top of the stack to an
    /// UNSIGNED script number.
    ///
    /// nVersion, nSequence, nLockTime and the trailing sighash type are
    /// unsigned 32-bit wire fields, but a Bitcoin script number is
    /// sign-magnitude: the high bit of the LAST byte is the sign. A bare
    /// OP_BIN2NUM therefore reads `feffffff` (0xfffffffe, the SDK's non-final
    /// default) as -2147483646 and `ffffffff` (the finality sentinel) as
    /// -2147483647, which makes `extractSequence(p) < 0xffffffff` true for the
    /// exact value it exists to exclude (W1 / FinalCountdown). Appending a
    /// zero byte first makes the value a five-byte non-negative number, so the
    /// whole 0..2^32-1 range reads as itself. Same trick
    /// emitStripScriptCodeVarint already uses for 0xfd/0xfe/0xff.
    fn emitUnsignedBin2Num(self: *LowerCtx) !void {
        try self.emitPushData(&.{0x00});
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_bin2num);
    }

    /// Slice the LEADING `length` bytes off the value on top of the stack:
    /// <length> OP_SPLIT OP_DROP [OP_BIN2NUM].
    fn emitLeadingExtract(self: *LowerCtx, length: i64, bin2num: bool) !void {
        try self.emitPushInt(length);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null); // left  (the field)
        try self.stack.push(self.allocator, null); // right (the rest)
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        if (bin2num) try self.emitOp(.op_bin2num);
    }

    /// Slice the absolute byte range [start, start + length) out of the value
    /// on top of the stack: <start> OP_SPLIT OP_NIP <length> OP_SPLIT OP_DROP
    /// [OP_BIN2NUM].
    fn emitAbsoluteExtract(self: *LowerCtx, start: i64, length: i64, bin2num: bool) !void {
        try self.emitPushInt(start);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(length);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
        if (bin2num) try self.emitOp(.op_bin2num);
    }

    /// Slice an end-relative field: OP_SIZE <trailing_offset> OP_SUB OP_SPLIT
    /// OP_NIP <inner_length> OP_SPLIT OP_DROP [OP_BIN2NUM].
    fn emitTrailingExtract(self: *LowerCtx, trailing_offset: i64, inner_length: i64, bin2num: bool) !void {
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(trailing_offset);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_sub);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        if (inner_length > 0) {
            try self.emitPushInt(inner_length);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_split);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_drop);
            _ = self.stack.pop();
        }
        if (bin2num) try self.emitOp(.op_bin2num);
    }

    // emitVarintEncoding encodes a script number length on top of the stack
    // as a Bitcoin varint byte sequence.
    //
    // Expects stack: [..., script, len]
    // Leaves stack:  [..., script, varint_bytes]
    //
    // Bitcoin varint format:
    //   len < 0xfd:        1 byte (len itself)
    //   len <= 0xffff:     0xfd + 2 bytes LE                (3 bytes)
    //   len <= 0xffffffff: 0xfe + 4 bytes LE                (5 bytes)
    //   otherwise:         0xff + 8 bytes LE                (9 bytes)
    //
    // We must support all four shapes; emitting a 3-byte varint for a script
    // whose length exceeds 0xffff produces a truncated value that no longer
    // matches what the BSV node uses for hashOutputs, breaking the
    // state-continuation hash equality assertion downstream.
    //
    // OP_NUM2BIN uses sign-magnitude encoding where high-bit values need an
    // extra sign byte; we generate one extra byte and then SPLIT off the
    // unsigned low bytes.
    fn emitVarintEncoding(self: *LowerCtx) !void {
        // Stack: [..., script, len]

        // IF len < 253: 1-byte varint.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(253);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_at_1byte = try self.stack.clone(self.allocator);
        try self.emitNumToLowBytes(1);
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_at_1byte;
        sm_at_1byte = .{};

        // ELSE-IF len <= 0xffff: 0xfd + 2-byte LE.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(0x10000);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_at_3byte = try self.stack.clone(self.allocator);
        try self.emitNumToLowBytes(2);
        try self.emitVarintPrefix(0xfd);
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_at_3byte;
        sm_at_3byte = .{};

        // ELSE-IF len <= 0xffffffff: 0xfe + 4-byte LE.
        try self.emitOp(.op_dup);
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(0x100000000);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_lessthan);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_if);
        _ = self.stack.pop();
        var sm_at_5byte = try self.stack.clone(self.allocator);
        try self.emitNumToLowBytes(4);
        try self.emitVarintPrefix(0xfe);
        try self.emitOp(.op_else);
        self.stack.deinit(self.allocator);
        self.stack = sm_at_5byte;
        sm_at_5byte = .{};

        // ELSE: 0xff + 8-byte LE. (Practically unreachable on BSV but kept
        // for spec completeness so we never silently truncate.)
        try self.emitNumToLowBytes(8);
        try self.emitVarintPrefix(0xff);

        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
        try self.emitOp(.op_endif);
        // --- Stack: [..., script, varint] ---
    }

    // emitNumToLowBytes: [..., len] -> [..., low_n_bytes]. Uses
    // NUM2BIN(n+1) then SPLIT(n) DROP to drop the sign byte.
    fn emitNumToLowBytes(self: *LowerCtx, n_bytes: i64) !void {
        try self.emitPushInt(n_bytes + 1);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.emitPushInt(n_bytes);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_drop);
        _ = self.stack.pop();
    }

    // emitVarintPrefix: [..., script, low_bytes] -> [..., script, prefix||low_bytes].
    //
    // The prefix slice MUST live in static memory (not the heap) because Zig's
    // GeneralPurposeAllocator overwrites freed memory with the 0xaa debug
    // pattern, and earlier attempts to heap-allocate the prefix byte caused
    // every emitted varint prefix to read back as 0xaa after the lowering ctx
    // was deinit'd. Static `&.{0xfd}` literals live in the binary's data
    // segment forever, so we hard-code the three call sites instead of
    // taking the byte as a runtime parameter.
    const VARINT_PREFIX_FD: []const u8 = &.{0xfd};
    const VARINT_PREFIX_FE: []const u8 = &.{0xfe};
    const VARINT_PREFIX_FF: []const u8 = &.{0xff};

    fn emitVarintPrefix(self: *LowerCtx, prefix_byte: u8) !void {
        const data: []const u8 = switch (prefix_byte) {
            0xfd => VARINT_PREFIX_FD,
            0xfe => VARINT_PREFIX_FE,
            0xff => VARINT_PREFIX_FF,
            else => unreachable,
        };
        try self.emitPushData(data);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_swap);
        const vp_top = self.stack.pop();
        const vp_next = self.stack.pop();
        try self.stack.push(self.allocator, vp_top);
        try self.stack.push(self.allocator, vp_next);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.emitOp(.op_cat);
        try self.stack.push(self.allocator, null);
    }

    // emitDropMoreVarintBytes drops `n` additional varint bytes from the
    // top of stack `rest`. Stack in: [..., rest], stack out: [..., rest_minus_n].
    fn emitDropMoreVarintBytes(self: *LowerCtx, n: i64) !void {
        try self.emitPushInt(n);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_split);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_nip);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
    }

    // ========================================================================
    // assert_op
    // ========================================================================

    fn lowerAssertOp(self: *LowerCtx, bind_name: []const u8, a: types.ANFLegacyAssert, terminal: bool) !void {
        try self.bringToTopAuto(a.condition);
        if (!terminal) {
            try self.emitOp(.op_verify);
            _ = self.stack.pop();
        }
        _ = bind_name;
    }

    // ========================================================================
    // if_expr
    // ========================================================================


    /// `lowerIfExpr` up to its then-arm (N-264): returns the task that lowers
    /// each arm in its own context (`lowerIfMid` between them) and then
    /// reconciles them (`lowerIfTail`).
    fn startIfTask(self: *LowerCtx, bind_name: []const u8, ie_value: types.ANFIfExpr, terminal_assert: bool) LowerError!LowerTask {
        const t = try self.allocator.create(IfTask);
        t.* = .{
            .parent = self,
            .bind_name = bind_name,
            .ie = ie_value,
            .terminal_assert = terminal_assert,
            .then_ctx = LowerCtx.init(self.allocator, self.program),
            .else_ctx = LowerCtx.init(self.allocator, self.program),
        };
        errdefer t.destroy();
        t.then_ctx.shared_helper_reads = self.helperReadsMemo();
        t.else_ctx.shared_helper_reads = self.helperReadsMemo();
        t.then_ctx.shared_gss = self.gssMap(); // F-0048
        t.else_ctx.shared_gss = self.gssMap();
        const ie = &t.ie;
        // The ANF wire format has no version field, and `--ir` / `--ir-parity`
        // are documented surfaces that feed a checked-in ANF JSON straight into
        // this pass. An ANF produced BEFORE the multi-result node carries the
        // trailing `__merge$` block WITHOUT results — back then the block was a
        // naming CONVENTION this pass recognised, and no tier recognises it any
        // more. Refuse it: the block can only be emitted by
        // `appendBranchResults`, which only runs for an `if` that declares
        // results. Emits no opcodes.
        if (ie.results.len == 0) {
            for (ie.then_bindings) |b| {
                if (std.mem.startsWith(u8, b.name, types.merged_local_temp_prefix)) {
                    return LowerError.StaleMergedLocalAnf;
                }
            }
            if (ie.else_bindings) |eb| {
                for (eb) |b| {
                    if (std.mem.startsWith(u8, b.name, types.merged_local_temp_prefix)) {
                        return LowerError.StaleMergedLocalAnf;
                    }
                }
            }
        }

        // Result slots are identified BY NAME — two identically-named results
        // are indistinguishable, so the layout assertion would be satisfied by
        // coincidence while one value silently replaced the other. ANF lowering
        // refuses the source shape; this guards the `--ir` path.
        if (ie.results.len > 1) {
            for (ie.results, 0..) |a, i| {
                for (ie.results[i + 1 ..]) |b| {
                    if (std.mem.eql(u8, a, b)) return LowerError.DuplicateDeclaredResults;
                }
            }
        }

        // NEW-015: does an ARM read the condition again?
        //
        // `last_uses` is keyed by the index of the ENCLOSING binding, and
        // `collectValueRefs` deliberately recurses into `then` / `else` so an
        // arm-only ref is not dropped early. Both facts together mean an arm's
        // read of the condition lands on THIS binding's index —
        // indistinguishable from a ref used only as the condition. `isLastUse`
        // then said "yes, consume it", `bringToTop` ROLLed the slot away, and
        // the arm looked for a value that was no longer there:
        //
        //     let f: boolean = c > 0n;
        //     assert(f ? c > 10n : !f);
        //     //  Value 'f' not found on stack (stack has 1 items: [c])
        //
        // Legal source, accepted by validate and typecheck, rejected here — so
        // there was no diagnostic a developer could act on. It only ever bit
        // when the condition local was DEAD after the `if`; one that stayed
        // live was already covered by the `> current_idx` rule below, which is
        // why the shape looked like it worked. `&&` / `||` desugar to this
        // node, so `f || !f` routes through the same path.
        var arm_refs: std.StringHashMapUnmanaged(void) = .empty;
        defer arm_refs.deinit(self.allocator);
        for (ie.then_bindings) |b| try collectValueRefs(self.allocator, b.value, &arm_refs);
        if (ie.else_bindings) |eb| {
            for (eb) |b| try collectValueRefs(self.allocator, b.value, &arm_refs);
        }
        const cond_read_in_arms = arm_refs.contains(ie.condition);

        try self.bringToTop(ie.condition, !cond_read_in_arms and self.isLastUse(ie.condition));
        _ = self.stack.pop();
        t.base_stack = try self.stack.clone(self.allocator);
        t.pre_if_names = try self.stack.namedSlots(self.allocator);

        const protected_refs = &t.protected_refs;
        var last_use_it = self.last_uses.iterator();
        while (last_use_it.next()) |entry| {
            if (entry.value_ptr.* > self.current_idx and self.stack.findDepth(entry.key_ptr.*) != null) {
                try protected_refs.put(self.allocator, entry.key_ptr.*, {});
            }
        }

        // A condition the arms re-read was PICKed just above, so the slot
        // survived OP_IF. Protect it for the same reason the merged-local block
        // below is protected: only ONE arm may hold the read, so letting that
        // arm consume the slot would leave the two arms at different depths
        // over a name the parent still models.
        if (cond_read_in_arms and self.stack.findDepth(ie.condition) != null) {
            try protected_refs.put(self.allocator, ie.condition, {});
        }

        // The K>=2 merged-local block reads every merged local in BOTH arms,
        // and that read is RECONCILIATION, not a use: it is what makes each arm
        // leave exactly K equally-named result slots for the N>=2 reconcile
        // below to adopt. So the merged locals must be copied, never consumed —
        // regardless of whether the ENCLOSING scope reads them again.
        //
        // `appendMergedLocalResults` (ANF lowering) states that as its premise:
        // "pass 1 always COPIES ... because a local live after the `if` is in
        // `outerProtectedRefs`". Enclosing-scope liveness is the wrong
        // question, and the premise silently failed for every merged local
        // whose last enclosing use IS this `if` — which is EVERY merged local
        // of an `if` in a loop body, since the body's last-use map ends at the
        // `if` itself.
        //
        // What happened then: pass 1 ROLLED instead of picking, the arm's stack
        // effect stopped being +K, the arms ended at different depths, phase 3
        // padded the shortfall with EMPTY pushes, the N-result layout check saw
        // an unnamed slot where it needed the merged name, and control fell
        // through to the single-slot fallback `push(bind_name)` — ONE stackMap
        // name registered for K physical results, with `acc`/`wacc` still
        // naming the dead pre-`if` slots.
        // `for (i<2) { if (i<5) { acc = acc + step; wacc = wacc + acc; } }`
        // with step = 3 produced wacc = 3 where the source says 9: silently in
        // a stateless contract, and as a permanently unspendable UTXO in a
        // stateful one.
        //
        // Byte-neutral for every program whose merged locals were already live
        // after the `if`: those names are already protected above, which is
        // precisely why those programs compiled correctly.
        //
        // Now driven by the node's DECLARED results instead of by recognising a
        // trailing `__merge$` block, so an arm-written property is protected on
        // the same footing as a rebound local.
        for (ie.results) |name| {
            if (self.stack.findDepth(name) != null) {
                try protected_refs.put(self.allocator, name, {});
            }
        }

        // F-0032: see `IfTask.live_after`.
        if (self.live_at_end) |live| {
            var live_it = live.iterator();
            while (live_it.next()) |entry| {
                if (entry.value_ptr.* <= self.current_idx + 1) try t.live_after.put(self.allocator, entry.key_ptr.*, {});
            }
            try lastRebinds(self.allocator, &t.live_after, ie.then_bindings, &t.then_live_at_end);
            try lastRebinds(self.allocator, &t.live_after, ie.else_bindings orelse &.{}, &t.else_live_at_end);
        }
        t.parent_counts = try t.base_stack.nameCounts(self.allocator);

        const then_ctx = &t.then_ctx;
        then_ctx.stack = try t.base_stack.clone(self.allocator);
        then_ctx.updated_props = try cloneVoidMap(self.allocator, self.updated_props);
        then_ctx.force_copy_bindings = try cloneVoidMap(self.allocator, self.force_copy_bindings);
        then_ctx.in_branch = true;
        // F-0130: see `dropRebindPredecessors`. An `if` that declares
        // results trims its arms down to them; the other cases are below,
        // where `declared_arm` is set. The else-arm takes the same value in `lowerIfMid`.
        then_ctx.in_inlined_helper = self.in_inlined_helper;
        then_ctx.slots_read_by_position = self.slots_read_by_position;
        then_ctx.helper_outputs = self.helper_outputs;
        then_ctx.live_at_end = &t.then_live_at_end;
        then_ctx.parent_counts = &t.parent_counts;
        // An `if` WITHOUT results nested in such an arm gets the rule too,
        // against its own parent's counts: whatever its arms leave behind
        // flows straight into the enclosing arm's trim, results of the
        // enclosing `if` included. So does an `if` with an else-arm (issue
        // #280): its arms must leave the same slots, and only the arm with the
        // loop holds the extra copy.
        const has_else_arm = if (ie.else_bindings) |eb| eb.len > 0 else false;
        if ((ie.results.len > 0 or has_else_arm or self.declared_arm != null) and !t.terminal_assert and !self.in_inlined_helper) {
            then_ctx.declared_arm = .{ .parent_counts = &t.parent_counts, .results = ie.results };
        }
        then_ctx.copy_ref_aliases = self.copy_ref_aliases;
        then_ctx.script_level_code_separator = self.script_level_code_separator;
        // N-007 / issue #130: the arm's cloned stack carries the parent's
        // reserved `__param_<name>` slot for a param that shadows a mutable
        // property, so the arm must resolve load_param through the same map.
        // LowerCtx.init starts with it EMPTY, and the arm then read the
        // same-named deserialized PROPERTY slot -- the stale on-chain state --
        // in place of the caller's witness argument. The map's keys and values
        // are owned by the program / the parent's owned_push_data, so a shallow
        // clone is enough.
        then_ctx.renamed_params = try self.renamed_params.clone(self.allocator);
        then_ctx.max_depth = self.max_depth;
        then_ctx.outer_protected_refs = protected_refs;
        // F-081: the same holds for array_literal metadata. An array declared
        // before the `if` is visible in the arm, and `checkMultiSig(sigs, pks)`
        // there needs its element refs; a fresh context has none and failed
        // with InvalidBuiltin. Copied, so an arm-local array does not leak out.
        try then_ctx.inheritArrays(self);
        return .{ .if_expr = t };
    }

    /// `lowerIfExpr` between its arms (N-264): finishes the then-arm and sets
    /// up the else-arm's context.
    fn lowerIfMid(self: *LowerCtx, t: *IfTask) LowerError!void {
        const terminal_assert = t.terminal_assert;
        const pre_if_names = &t.pre_if_names;
        const protected_refs = &t.protected_refs;
        const base_stack = &t.base_stack;
        const then_ctx = &t.then_ctx;
        const else_ctx = &t.else_ctx;
        try then_ctx.drainBranchPrivateResidue(pre_if_names);
        if (terminal_assert and then_ctx.stack.depth() > 1) {
            const excess = then_ctx.stack.depth() - 1;
            var i: usize = 0;
            while (i < excess) : (i += 1) {
                try then_ctx.emitOp(.op_nip);
                try then_ctx.stack.removeAtDepth(self.allocator, 1);
            }
        }
        // N-072: under a terminal assert the arm's one remaining slot is its
        // VERDICT, which nothing reads by name. It must not keep the name of the
        // parent local it asserted (`const x = a; if (c) { assert(x); } else
        // { assert(b); }`): phase 1 below would then see "the else-arm consumed
        // `x`, the then-arm did not", DROP the verdict to match, and phase 3 pad
        // the depth back with OP_0 -- an arm that always fails.
        if (terminal_assert and then_ctx.stack.depth() >= 1) {
            _ = then_ctx.stack.pop();
            try then_ctx.stack.push(self.allocator, null);
        }

        else_ctx.stack = try base_stack.clone(self.allocator);
        else_ctx.updated_props = try cloneVoidMap(self.allocator, self.updated_props);
        else_ctx.force_copy_bindings = try cloneVoidMap(self.allocator, self.force_copy_bindings);
        else_ctx.in_branch = true;
        else_ctx.declared_arm = then_ctx.declared_arm; // F-0130, see then_ctx
        else_ctx.in_inlined_helper = self.in_inlined_helper;
        else_ctx.slots_read_by_position = self.slots_read_by_position;
        else_ctx.helper_outputs = self.helper_outputs;
        else_ctx.live_at_end = &t.else_live_at_end;
        else_ctx.parent_counts = &t.parent_counts;
        else_ctx.copy_ref_aliases = self.copy_ref_aliases;
        else_ctx.script_level_code_separator = self.script_level_code_separator;
        else_ctx.renamed_params = try self.renamed_params.clone(self.allocator); // N-007, see then_ctx
        else_ctx.max_depth = self.max_depth;
        else_ctx.outer_protected_refs = protected_refs;
        try else_ctx.inheritArrays(self); // F-081, see then_ctx
    }

    /// `lowerIfExpr` after its arms (N-264): the reconciliation.
    fn lowerIfTail(self: *LowerCtx, t: *IfTask) LowerError!void {
        const bind_name = t.bind_name;
        const ie = &t.ie;
        const terminal_assert = t.terminal_assert;
        const pre_if_names = &t.pre_if_names;
        const then_ctx = &t.then_ctx;
        const else_ctx = &t.else_ctx;
        const else_bindings = ie.else_bindings orelse &.{};
        try else_ctx.drainBranchPrivateResidue(pre_if_names);
        if (terminal_assert and else_ctx.stack.depth() > 1) {
            const excess = else_ctx.stack.depth() - 1;
            var i: usize = 0;
            while (i < excess) : (i += 1) {
                try else_ctx.emitOp(.op_nip);
                try else_ctx.stack.removeAtDepth(self.allocator, 1);
            }
        }
        // N-072, see then_ctx above
        if (terminal_assert and else_ctx.stack.depth() >= 1) {
            _ = else_ctx.stack.pop();
            try else_ctx.stack.push(self.allocator, null);
        }

        if (self.slots_read_by_position and !terminal_assert) try self.refuseUnequalSpanEffects(then_ctx, else_ctx);

        // Phase 1: collect consumed names from both directions.
        //
        // NEW-018: counted by MULTIPLICITY, not by name-set membership.
        //
        // A parent stack legitimately holds the same name in more than one slot
        // — a loop rebinding a local leaves one slot per unrolled iteration, all
        // named `acc`, of which only the shallowest is ever read (the model
        // resolves a name to its shallowest slot). When an arm ROLLs that live
        // slot away, the name is STILL in the arm's name SET because the dead
        // residue slot beneath it carries the same name — so the set-difference
        // this phase used to compute saw nothing consumed, emitted no matching
        // drop in the sibling, and left the two arms one slot apart.
        //
        // Phase 3 then "fixed" the depth with an anonymous pad. A pad restores
        // the COUNT but not the POSITION: the arm that lost a slot from the
        // middle of the region gets a placeholder next to its result, while the
        // sibling still holds the real value in the original slot. The two arms
        // leave positionally different stacks, the parent adopts one of them,
        // and every slot the other arm holds below the result is off by one:
        //
        //     let acc = p; let wacc = 0n;
        //     for (…) for (…) { acc = acc + p; wacc = wacc + acc; }
        //     let br0 = 0n; const sib0 = p;
        //     if (p === 0n) { br0 = p; }
        //     assert((p >= 0n ? acc >= 0n : false) ? (br0 < sib0) : false);
        //
        // The inner conditional is the CONDITION of the outer one. Its then-arm
        // consumes the live `acc`; the parent holds `acc` twice, so phase 1
        // missed it and the arms came back as `[t · br0 sib0 …]` against
        // `[t br0 sib0 acc …]`. With p = 1 the source ACCEPTS and the AST
        // interpreter accepts; the script engines reject the spend with "The top
        // stack element must be truthy after script evaluation" — an ordinary
        // contract deployed to a permanently unspendable UTXO. It needs no `&&`:
        // a plain nested ternary reaches it, and `a && b && c` is
        // left-associative, so it is also what blocked the short-circuit desugar.
        //
        // Counting occurrences instead makes the sibling drop its matching slot,
        // both arms end at the same depth with the same layout, and no pad is
        // needed at all. Byte-neutral for every parent stack with no duplicated
        // name: for a name held once, "parent has 1, arm has 0" is exactly the
        // old `post_then_names.get(name) == null`, and the drop depths are the
        // same list.
        var pre_if_counts = try self.stack.nameCounts(self.allocator);
        defer pre_if_counts.deinit(self.allocator);
        var then_counts = try then_ctx.stack.nameCounts(self.allocator);
        defer then_counts.deinit(self.allocator);
        var else_counts = try else_ctx.stack.nameCounts(self.allocator);
        defer else_counts.deinit(self.allocator);

        var consumed_names = std.ArrayListUnmanaged([]const u8).empty;
        defer consumed_names.deinit(self.allocator);
        var else_consumed_names = std.ArrayListUnmanaged([]const u8).empty;
        defer else_consumed_names.deinit(self.allocator);
        // Iterate the parent's slots, not the count map, so the result order is
        // deterministic — hash-map iteration order is not.
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(self.allocator);
        var pi: usize = 0;
        while (pi < self.stack.depth()) : (pi += 1) {
            const name = self.stack.peekAtDepth(pi) orelse continue;
            if (seen.get(name) != null) continue;
            try seen.put(self.allocator, name, {});
            const held = pre_if_counts.get(name) orelse 0;
            const then_held = then_counts.get(name) orelse 0;
            const else_held = else_counts.get(name) orelse 0;
            // An arm can also hold MORE copies of a name than the parent: two
            // conditionals in a row that rebind it leave a slot each. The sibling
            // then drops every copy beyond the ones the other arm still has, not one
            // per slot the other arm lost. The same number unless the arm has extras.
            if (then_held < @min(held, else_held)) {
                var j = then_held;
                while (j < else_held) : (j += 1) {
                    try consumed_names.append(self.allocator, name);
                }
            } else if (else_held < @min(held, then_held)) {
                var j = else_held;
                while (j < then_held) : (j += 1) {
                    try else_consumed_names.append(self.allocator, name);
                }
            }
        }

        // F-0032: matching the arms drops the SHALLOWEST slot of the name in the
        // sibling, its live value. That is only right for a name nothing reads
        // again. Checked rather than assumed. Emits no opcodes.
        for ([_][]const []const u8{ consumed_names.items, else_consumed_names.items }) |names| {
            for (names) |name| {
                if (t.readLater(name)) return LowerError.ConditionalArmGivesUpLiveSlot;
            }
        }

        var consumed_depths = try else_ctx.stack.dropDepthsFor(self.allocator, consumed_names.items);
        defer consumed_depths.deinit(self.allocator);
        var else_consumed_depths = try then_ctx.stack.dropDepthsFor(self.allocator, else_consumed_names.items);
        defer else_consumed_depths.deinit(self.allocator);

        for (consumed_depths.items) |depth| {
            try removeBranchValueAtDepth(else_ctx, depth);
        }
        for (else_consumed_depths.items) |depth| {
            try removeBranchValueAtDepth(then_ctx, depth);
        }

        // Issue #178: both arms now hold the same inherited slots, but not
        // necessarily in the parent's ORDER. Rebinding a local that is dead
        // after the `if` consumes its slot and pushes the new value on top
        // (`w = w - 1n` turns `[w k]` into `[k w]`); a nested `if` without
        // `else` that rebinds a live local leaves the new value on top of its
        // neighbours. Everything below reads the arms by position and the
        // parent goes on modelling its own order, so a read of a moved slot on
        // that path took its neighbour's value.
        //
        // Roll each arm's inherited slots back into the parent's pre-`if`
        // order: the same contract the #149 `sink_below` repair keeps for
        // declared results, one layer earlier, so the parent's model of every
        // slot it does not adopt stays "the depth it recorded before the
        // branch" on every path. Emits nothing for an arm already in that
        // order. Before the result trim, which removes the slots just beneath
        // the results and so needs every inherited slot below them.
        var inherited_order_list = try then_ctx.parentOrder(&self.stack);
        defer inherited_order_list.deinit(self.allocator);
        var else_inherited_order = try else_ctx.parentOrder(&self.stack);
        defer else_inherited_order.deinit(self.allocator);
        const inherited_order: []const []const u8 = inherited_order_list.items;
        if (inherited_order.len != else_inherited_order.items.len) return LowerError.BranchLayoutMismatch;
        for (inherited_order, else_inherited_order.items) |tn, en| {
            if (!std.mem.eql(u8, tn, en)) return LowerError.BranchLayoutMismatch;
        }
        try then_ctx.alignInheritedLayout(&self.stack, inherited_order);
        try else_ctx.alignInheritedLayout(&self.stack, inherited_order);

        // Branch-merged locals: trim each arm down to exactly its K result slots.
        //
        // ANF lowering ends both arms with an identical K-binding block that
        // rebinds every merged local from a `__merge$<i>` temp (see
        // appendMergedLocalResults). That block leaves the K live values on top
        // in the same canonical order in both arms — but BENEATH them each arm
        // still holds whatever its own body produced, and those differ per arm,
        // which is exactly what the N>=2 reconcile further down compares.
        // Everything beneath the K results is dead: the block copied each
        // merged local before rebinding it, and a branch-local binding is not
        // visible after the `if`.
        //
        // Runs AFTER the phase-2 consumption drops, so both arms have given up
        // the same parent slots and share one base depth.
        //
        // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is.
        // Phase 1 now makes both arms give up the same slot of a name the parent
        // holds twice, so the base depth has to count that slot as given up too
        // — otherwise target_depth is one too high, the trim below does nothing,
        // and the layout assertion fires on a well-formed program.
        const n_declared = ie.results.len;
        if (n_declared >= 1) {
            var still_held_counts = try then_ctx.stack.nameCounts(self.allocator);
            defer still_held_counts.deinit(self.allocator);
            var consumed_from_parent: usize = 0;
            var merge_it = pre_if_counts.iterator();
            while (merge_it.next()) |entry| {
                const held = entry.value_ptr.*;
                const kept = still_held_counts.get(entry.key_ptr.*) orelse 0;
                if (held > kept) consumed_from_parent += held - kept;
            }
            const target_depth = self.stack.depth() - consumed_from_parent + n_declared;
            for ([_]*LowerCtx{ then_ctx, else_ctx }) |arm_ctx| {
                while (arm_ctx.stack.depth() > target_depth) {
                    // X-0032: the trim assumes every slot beneath the results
                    // is dead. A local the arm reassigns only inside a NESTED
                    // conditional is not among `results`, its new value sits
                    // here and an earlier copy stays deeper; dropping it leaves
                    // every later read on the earlier copy. Refuse (emits no
                    // opcodes). Same rule as the TS reference; the lowerer is
                    // an error-enum channel, so the name is the diagnostic.
                    if (arm_ctx.stack.peekAtDepth(n_declared)) |doomed| {
                        if (t.readLater(doomed) and arm_ctx.stack.count(doomed) > 1) {
                            var doomed_is_result = false;
                            for (ie.results) |r| {
                                if (std.mem.eql(u8, r, doomed)) doomed_is_result = true;
                            }
                            if (!doomed_is_result) return LowerError.ConditionalReassignsLocalOnlyInNestedConditional;
                        }
                    }
                    try removeBranchValueAtDepth(arm_ctx, n_declared);
                }
            }

            // The declared contract, checked rather than assumed: after the
            // trim, each arm's top N slots must BE the declared results, in the
            // declared order (`results[0]` deepest). `appendBranchResults` is
            // what makes this true; if it ever stops being true the arms
            // disagree on layout, which is precisely the failure that produced
            // the 2026-08 miscompile family. Emits no opcodes.
            const arms = [_]struct { label: []const u8, ctx: *LowerCtx }{
                .{ .label = "then", .ctx = then_ctx },
                .{ .label = "else", .ctx = else_ctx },
            };
            for (arms) |arm| {
                if (arm.ctx.stack.depth() != target_depth) {
                    std.log.warn(
                        "stack lowering: branch result layout mismatch -- the {s}-arm of the " ++
                            "conditional ends at depth {d}, but its {d} declared result(s) " ++
                            "require depth {d}. binding='{s}'.",
                        .{ arm.label, arm.ctx.stack.depth(), n_declared, target_depth, bind_name },
                    );
                    return LowerError.BranchResultDepthMismatch;
                }
                var li: usize = 0;
                while (li < n_declared) : (li += 1) {
                    const want = ie.results[n_declared - 1 - li];
                    const got = arm.ctx.stack.peekAtDepth(li);
                    if (got == null or !std.mem.eql(u8, got.?, want)) {
                        std.log.warn(
                            "stack lowering: branch result layout mismatch -- the {s}-arm of the " ++
                                "conditional holds '{s}' where the node declares '{s}' (slot {d}). " ++
                                "Every later operand would resolve to the wrong slot. binding='{s}'.",
                            .{ arm.label, got orelse "<unnamed>", want, n_declared - 1 - li, bind_name },
                        );
                        return LowerError.BranchResultDepthMismatch;
                    }
                }
            }
        }

        // Besides its value, an arm can leave unread locals of a private method
        // called there: the last one is on top when the method returns nothing,
        // and one named like a leftover of an earlier call is not drained. When
        // the arms leave different ones, phase 3 or the depth check after
        // OP_ENDIF refuses, so drop them. The value is the slot named like the
        // arm's last binding. When only one arm has one, the conditional has no
        // value: drop that slot too. A slot of a property is state, which no use
        // list names: leave it to the checks.
        if (n_declared == 0 and !terminal_assert and !self.slots_read_by_position and
            ie.then_bindings.len > 0 and else_bindings.len > 0)
        {
            var arm_counts = try then_ctx.stack.nameCounts(self.allocator);
            defer arm_counts.deinit(self.allocator);
            var base = self.stack.depth();
            var held_it = pre_if_counts.iterator();
            while (held_it.next()) |entry| base -= entry.value_ptr.* -| (arm_counts.get(entry.key_ptr.*) orelse 0);
            const a = then_ctx.stack.depth() -| base;
            const b = else_ctx.stack.depth() -| base;
            var differ = a != b;
            if (a == b and a >= 2) {
                for (0..a) |d| {
                    const then_name = then_ctx.stack.peekAtDepth(d) orelse "";
                    if (then_name.len == 0 or !sameSlotName(then_name, else_ctx.stack.peekAtDepth(d))) differ = true;
                }
            }
            const keep: usize = if (a > 0 and b > 0 and
                sameSlotName(then_ctx.stack.peekAtDepth(0), ie.then_bindings[ie.then_bindings.len - 1].name) and
                sameSlotName(else_ctx.stack.peekAtDepth(0), else_bindings[else_bindings.len - 1].name)) 1 else 0;
            var drop = differ and (keep == 1 or !self.last_uses.contains(bind_name));
            for ([_]*LowerCtx{ then_ctx, else_ctx }) |arm_ctx| {
                for (keep..@max(keep, arm_ctx.stack.depth() -| base)) |d| {
                    const name = arm_ctx.stack.peekAtDepth(d) orelse continue;
                    if (t.readLater(name)) drop = false;
                    for (self.program.properties) |prop| {
                        if (std.mem.eql(u8, prop.name, name)) drop = false;
                    }
                }
            }
            if (drop) {
                for ([_]*LowerCtx{ then_ctx, else_ctx }) |arm_ctx| {
                    while (arm_ctx.stack.depth() > base + keep) try removeBranchValueAtDepth(arm_ctx, keep);
                }
            }
        }

        // Phase 3: depth-balance reconciliation after ALL drops (issue #99 Bug 1).
        // Compensate the FULL depth difference between the branches — NOT just a
        // single item. A conditional write of N state fields leaves N result
        // values on the then-branch, so the (empty) else-branch must preserve N
        // old values. The previous single-shot check only balanced a 1-item
        // difference, leaving N>=2 conditional writes imbalanced by (N-1).
        while (then_ctx.stack.depth() > else_ctx.stack.depth()) {
            const result_depth = then_ctx.stack.depth() - else_ctx.stack.depth() - 1;
            const then_name = then_ctx.stack.peekAtDepth(result_depth);
            if (else_bindings.len == 0 and then_name != null and else_ctx.stack.findDepth(then_name.?) != null) {
                const var_depth = else_ctx.stack.findDepth(then_name.?).?;
                try duplicateBranchValueAtDepth(else_ctx, var_depth, then_name);
            } else {
                // N-262: padding an EMPTY else arm is the legitimate #99
                // fallback; padding a NON-EMPTY one writes a placeholder the
                // post-ENDIF code reads as a value. Same sentence as Go's R-161
                // guard.
                if (else_bindings.len != 0) {
                    std.log.warn(
                        "internal codegen error: conditional needs {d} placeholder push(es) to balance a NON-EMPTY else arm (then depth {d} != else depth {d}); an empty push there becomes a value the post-ENDIF code reads (see GitHub issue #99 and the OP_0-in-the-taken-arm shape); binding=\"{s}\"",
                        .{ then_ctx.stack.depth() - else_ctx.stack.depth(), then_ctx.stack.depth(), else_ctx.stack.depth(), bind_name },
                    );
                    return LowerError.BranchStackMismatch;
                }
                try else_ctx.emitPushData("");
                try else_ctx.stack.push(self.allocator, null);
                else_ctx.trackDepth();
            }
        }
        while (else_ctx.stack.depth() > then_ctx.stack.depth()) {
            if (ie.then_bindings.len != 0) {
                std.log.warn(
                    "internal codegen error: conditional needs {d} placeholder push(es) to balance a NON-EMPTY then arm (else depth {d} != then depth {d}); binding=\"{s}\"",
                    .{ else_ctx.stack.depth() - then_ctx.stack.depth(), else_ctx.stack.depth(), then_ctx.stack.depth(), bind_name },
                );
                return LowerError.BranchStackMismatch;
            }
            try then_ctx.emitPushData("");
            try then_ctx.stack.push(self.allocator, null);
            then_ctx.trackDepth();
        }

        // Layer B — branch-balance invariant (#99 Bug 1 guard; pre-existing).
        if (then_ctx.stack.depth() != else_ctx.stack.depth()) {
            return LowerError.BranchStackMismatch;
        }

        // Layer D: equal depth is not enough, the arms must agree slot by slot
        // on every name the parent can read after OP_ENDIF. A slot only one arm
        // names is skipped: a phase-3 placeholder, or the `if`'s own value,
        // which each arm binds under its own temporary. Two different parent
        // names at the same depth mean one path reads its neighbour's value
        // (#178). Emits no opcodes.
        {
            var d: usize = 0;
            while (d < then_ctx.stack.depth()) : (d += 1) {
                const tn = then_ctx.stack.peekAtDepth(d) orelse continue;
                const en = else_ctx.stack.peekAtDepth(d) orelse continue;
                if (!std.mem.eql(u8, tn, en) and pre_if_names.contains(tn) and pre_if_names.contains(en)) {
                    return LowerError.BranchLayoutMismatch;
                }
            }
        }

        // N-100: an `else` CLAUSE exists only if the else arm still has a body
        // once the peephole has run over it.
        //
        // The other six tiers keep a branch STRUCTURED all the way to the
        // emitter (`StackOp{Op:"if", Then, Else}`); their optimizer recurses
        // into each arm (`compilers/go/codegen/optimizer.go`:
        // `optimizedElse = OptimizeStackOps(op.Else)`) and their emitter asks
        // the question afterwards (`compilers/go/codegen/emit.go#emitIf`:
        // `if len(elseOps) > 0`). Zig flattens the branch into a linear
        // instruction stream right here, so asking `else_ctx.instructions.len`
        // asked it BEFORE the peephole — and the peephole runs later, over the
        // already-flattened stream, where it can delete the arm's body but not
        // the `OP_ELSE` this function had already committed to.
        //
        // A trivial private helper is the commonest producer: the `@this`
        // receiver marker lowers to `push 0` and `lowerMethodCall` drops it
        // again, leaving `push_int 0, OP_DROP` — peephole rule 1 — as the arm's
        // entire body. `assert((f ? this.a : this.hx(x)) === this.a)` then came
        // out `7c 63 00 77 67 68 00 9c` against the six-tier
        // `7c 63 00 77 68 00 9c`. It is not about calls, though: `p + 0n`
        // (rule 6) and `p - 0n` (rule 7) used to erase the same way (both
        // rules were removed by F-001).
        //
        // Optimizing here is byte-neutral for every other program. No peephole
        // rule names `op_if` / `op_else` / `op_endif` in any window position, so
        // no rewrite can ever span an arm boundary — the arm-local pass and the
        // later whole-method pass reach the same fixed point on the same
        // subsequence. The arms must be REPLACED by their optimized form, not
        // just measured: dropping the `OP_ELSE` while appending the unoptimized
        // body would splice that body onto the end of the THEN arm.
        //
        // N-343: the optimized arms' chunks are LINKED into this context's
        // stream, not copied, with `OP_IF`, `OP_ELSE` and `OP_ENDIF` each a
        // chunk of their own so the span can be marked frozen. Each arm's
        // chunks are owned here until linked in, and freed on an error.
        var then_arm = try optimizeArm(then_ctx, "then", bind_name);
        defer then_arm.chunks.deinit(self.inst_allocator);
        var else_arm = try optimizeArm(else_ctx, "else", bind_name);
        defer else_arm.chunks.deinit(self.inst_allocator);

        try self.sealTail();
        try self.emitOp(.op_if);
        try self.sealTail();
        const if_chunk = self.sealed.tail.?;
        self.sealed.appendList(then_arm.chunks);
        then_arm.chunks = .{};
        // N-368: only OP_IF carries the `if`'s location. OP_ELSE / OP_ENDIF are
        // structural glue the TS reference leaves unmapped (06-emit.ts clears
        // the location after the last arm op), so they must not be anchored to
        // the `if` line. The ops reconciling the stack after OP_ENDIF keep it.
        const if_loc = self.current_source_loc;
        self.current_source_loc = null;
        if (else_arm.chunks.head != null) {
            try self.emitOp(.op_else);
            try self.sealTail();
            self.sealed.appendList(else_arm.chunks);
            else_arm.chunks = .{};
        }
        try self.emitOp(.op_endif);
        try self.sealTail();
        self.current_source_loc = if_loc;
        if (then_arm.converged and else_arm.converged) if_chunk.frozen_end = self.sealed.tail.?;

        // Transfer ownership of push_data buffers allocated by the branch
        // contexts to self, so the `push_data` slices we just copied into
        // self.instructions remain valid after then_ctx/else_ctx.deinit()
        // runs and frees their owned buffers. Without this, branch-allocated
        // buffers (e.g., hex-decoded ByteString property initial values)
        // would be freed, and Debug mode fills freed memory with 0xaa,
        // producing corrupt push_data output.
        try self.owned_push_data.appendSlice(self.allocator, then_ctx.owned_push_data.items);
        then_ctx.owned_push_data.clearRetainingCapacity();
        try self.owned_push_data.appendSlice(self.allocator, else_ctx.owned_push_data.items);
        else_ctx.owned_push_data.clearRetainingCapacity();

        // Physical slots this function drops AFTER OP_ENDIF, while reconciling
        // the parent stackMap against the arms' results. Counted because the
        // invariant at the end of lowerIf cannot compare the two depths
        // directly: the post-ENDIF reconcile legitimately ROLL/DROPs stale slots
        // out from under the results, so those drops have to be added back
        // before comparing.
        var post_endif_drops: usize = 0;

        // NEW-018: counted by MULTIPLICITY, for the same reason phase 1 is. When
        // the arms consume the live slot of a name the parent holds twice, the
        // parent must give up one slot too — the set test kept both, so the
        // parent modelled one more slot than the arms physically left and the
        // adopt below saw arm_depth == parent_depth and pushed nothing at all.
        var post_branch_counts = try then_ctx.stack.nameCounts(self.allocator);
        defer post_branch_counts.deinit(self.allocator);
        var reconcile_it = pre_if_counts.iterator();
        while (reconcile_it.next()) |entry| {
            const held = entry.value_ptr.*;
            const kept = post_branch_counts.get(entry.key_ptr.*) orelse 0;
            var excess: usize = if (held > kept) held - kept else 0;
            while (excess > 0) : (excess -= 1) {
                const d = self.stack.findDepth(entry.key_ptr.*) orelse break;
                try self.stack.removeAtDepth(self.allocator, d);
            }
        }

        // #178: what the parent still models is exactly the slots both arms
        // inherited, and the arms were rolled into the parent's order above.
        // Checked rather than assumed. Emits no opcodes.
        {
            var k: usize = 0;
            for (self.stack.slots.items) |slot| {
                const name = slot orelse continue;
                if (k >= inherited_order.len or !std.mem.eql(u8, name, inherited_order[k])) {
                    return LowerError.BranchLayoutMismatch;
                }
                k += 1;
            }
            if (k != inherited_order.len) return LowerError.BranchLayoutMismatch;
        }

        // C27: the N>=2 result reconcile below also applies when the else-branch
        // is PRESENT and BOTH arms wrote the same N mutable fields (e.g. each
        // branch runs `this.a = ...; this.b = ...`). This is the else-present
        // twin of the empty-else fix (#99 Bug 1). Without it, lowerIf falls
        // through to `push(bind_name)` further down — registering ONE stackMap
        // name for N physical results — so state serialization emits against the
        // wrong slot (OP_NUM2BIN on a byte string) and the continuation is
        // unspendable (a funds-safety bug). Only fire when both arms leave the
        // identical top-N property names in the identical order, so a single
        // post-ENDIF reconcile is valid regardless of which branch the spender
        // takes. The single-field same-property case (N==1, "turn flip") is
        // unaffected — it still takes the dedicated path below.
        const then_depth = then_ctx.stack.depth();
        const self_depth = self.stack.depth();
        const else_depth = else_ctx.stack.depth();
        const n_results: usize = if (then_depth > self_depth) then_depth - self_depth else 0;
        var else_matches_then_n_result_layout = false;
        if (else_bindings.len > 0 and n_results >= 2 and else_depth > self_depth and else_depth - self_depth == n_results) {
            else_matches_then_n_result_layout = true;
            var mi: usize = 0;
            while (mi < n_results) : (mi += 1) {
                const tn = then_ctx.stack.peekAtDepth(mi);
                const en = else_ctx.stack.peekAtDepth(mi);
                if (tn == null or en == null or !std.mem.eql(u8, tn.?, en.?)) {
                    else_matches_then_n_result_layout = false;
                    break;
                }
            }
        }

        // X-0032, zero-result route: the fallback below registers the arms'
        // top slot under the `if`'s own name. When that slot is a local an arm
        // reassigned only inside a nested conditional, the parent keeps the
        // earlier copy under the local's name and every later read takes it.
        // Computed here (pure reads; the parent is not changed before the
        // fallback on any path that reaches it) and raised only on the two
        // fallback paths. Same rule as the TS reference.
        var stale_fallback_adopt = false;
        for ([_]*LowerCtx{ then_ctx, else_ctx }) |arm_ctx| {
            if (arm_ctx.stack.depth() == 0) continue;
            if (arm_ctx.stack.peekAtDepth(0)) |top| {
                if (!std.mem.eql(u8, top, bind_name) and t.readLater(top) and self.stack.findDepth(top) != null) {
                    stale_fallback_adopt = true;
                }
            }
        }

        if (n_declared >= 1) {
            // DECLARED RESULTS. Both arms were normalised by
            // `appendBranchResults` and the layout check above proved they hold
            // exactly `results`, so the parent adopts them BY THE DECLARED
            // ORDER -- no counting of trailing `__merge$` bindings, no
            // comparison of arm depths, no inference of which names are still
            // live. `results[0]` is the deepest slot, matching the order pass 2
            // of the normalisation rebound them in.
            //
            // Then each parent slot the block shadows (the pre-`if` binding of
            // a merged local, the stale value of a written property) is
            // physically rolled out from under the results, exactly as the
            // pre-existing N>=2 reconcile did -- which is why the four
            // `__merge$` goldens keep their bytes.
            for (ie.results) |name| {
                try self.stack.push(self.allocator, name);
            }
            // How far below the result block the deepest stale slot sat.
            // Adopting a result puts it ON TOP, but its pre-`if` binding lived
            // at depth `d`, i.e. BENEATH the `d - n_declared` slots in between.
            // Removing the stale copy does not reorder those in-between slots,
            // so after the loop the adopted result has crossed them: the layout
            // is rotated even though the NAME SET and the DEPTH are both
            // unchanged. That is invisible to the reconcile's name-set check
            // and to Layer C's depth check, and it is the whole of issue #149
            // -- see `sink_below` below.
            var sink_below: usize = 0;
            var ri2: usize = n_declared;
            while (ri2 > 0) {
                ri2 -= 1;
                const name = ie.results[ri2];
                var d: usize = n_declared;
                while (d < self.stack.depth()) : (d += 1) {
                    if (self.stack.peekAtDepth(d)) |nm2| {
                        if (std.mem.eql(u8, nm2, name)) {
                            // NOT `removeStalePropertyAtDepth` — that helper
                            // nips at depth 1, and the reference tier does not:
                            // TS emits `push d + roll(depth=d) + drop` here and
                            // its peephole folds `push 1 + roll 1` to OP_SWAP
                            // (leaving OP_SWAP OP_DROP, not OP_NIP) and
                            // `push 2 + roll 2` to OP_ROT. N-216: the roll used
                            // to carry depth `d + 1`, so neither fold fired and
                            // this site emitted the literal pair; Zig has no
                            // typed roll depth, so the folded forms are written
                            // out here.
                            switch (d) {
                                1 => try self.emitOp(.op_swap),
                                2 => try self.emitOp(.op_rot),
                                else => {
                                    try self.emitPushInt(@intCast(d));
                                    try self.stack.push(self.allocator, null);
                                    try self.emitOp(.op_roll);
                                    _ = self.stack.pop();
                                },
                            }
                            const rolled = self.stack.peekAtDepth(d);
                            try self.stack.removeAtDepth(self.allocator, d);
                            try self.stack.push(self.allocator, rolled);
                            try self.emitOp(.op_drop);
                            _ = self.stack.pop();
                            post_endif_drops += 1;
                            const crossed = d - n_declared;
                            if (crossed < sink_below) {
                                sink_below -= 1;
                            } else {
                                sink_below = crossed;
                            }
                            break;
                        }
                    }
                }
            }

            // Restore the inherited layout: sink the whole result block back
            // under the `sink_below` slots it just crossed, so BOTH paths of
            // the enclosing `if` leave the same slot order and every
            // post-OP_ENDIF read resolves against the layout it was generated
            // for. Rolling the deepest item of the `n_declared + sink_below`
            // window to the top, `sink_below` times, lifts those slots back
            // above the results while preserving their own relative order.
            // Applied unconditionally, NOT gated on this `if`'s own else. The
            // asymmetry that makes #149 unspendable belongs to the ENCLOSING
            // `if` (whose fall-through path keeps the pre-`if` layout), and
            // `lowerIf` has no view of its parent here. Gating on
            // `else_bindings.len == 0` was measured and is WRONG: the #149
            // inner `if` has a real else, so the gate disables the repair
            // exactly where it is needed. Restoring the pre-`if` order
            // unconditionally keeps the parent's own model -- names at the
            // depths it recorded before the branch -- true on every path.
            if (sink_below > 0) {
                const window_size = n_declared + sink_below;
                // F-0031: the lift is only sound for slots the results do not shadow.
                // `x = x + 1n` copies `x` when the name is read again later, so the
                // previous value stays behind as a dead slot still NAMED `x`. Lifted
                // above the adopted result `x` it would win every later read. Leave the
                // results on top then: the stack map already describes that layout, and
                // an enclosing arm rolls its inherited slots back into its parent's
                // order itself (#178).
                var lifts = sink_below;
                var dd: usize = n_declared;
                while (dd < window_size) : (dd += 1) {
                    const dead = self.stack.peekAtDepth(dd) orelse continue;
                    for (ie.results) |r| {
                        if (std.mem.eql(u8, r, dead)) lifts = 0;
                    }
                }
                var sj: usize = 0;
                while (sj < lifts) : (sj += 1) {
                    // N-231: TS emits `push(window_size - 1) +
                    // roll(depth=window_size - 1)`, which its peephole folds to
                    // OP_SWAP / OP_ROT at 1 / 2 (the roll used to carry depth
                    // `window_size`, so it never folded).
                    switch (window_size - 1) {
                        1 => try self.emitOp(.op_swap),
                        2 => try self.emitOp(.op_rot),
                        else => {
                            try self.emitPushInt(@intCast(window_size - 1));
                            try self.stack.push(self.allocator, null);
                            try self.emitOp(.op_roll);
                            _ = self.stack.pop();
                        },
                    }
                    const lifted = self.stack.peekAtDepth(window_size - 1);
                    try self.stack.removeAtDepth(self.allocator, window_size - 1);
                    try self.stack.push(self.allocator, lifted);
                }
            }
        } else if (then_depth > self_depth and n_results >= 2 and (else_bindings.len == 0 or else_matches_then_n_result_layout)) {
            // #99 Bug 1: a conditional write of N>=2 state fields leaves N result
            // values on top; record them in their on-stack order, then remove
            // the N stale old property values beneath them.
            const result_count = then_ctx.stack.depth() - self.stack.depth();
            var ri: usize = result_count;
            while (ri > 0) {
                ri -= 1;
                const nm = then_ctx.stack.peekAtDepth(ri);
                try self.stack.push(self.allocator, if (nm) |n| n else bind_name);
            }
            var rj: usize = 0;
            while (rj < result_count) : (rj += 1) {
                const name = self.stack.peekAtDepth(rj) orelse continue;
                var d: usize = result_count;
                while (d < self.stack.depth()) : (d += 1) {
                    if (self.stack.peekAtDepth(d)) |nm2| {
                        if (std.mem.eql(u8, nm2, name)) {
                            try removeStalePropertyAtDepth(self, d);
                            post_endif_drops += 1;
                            break;
                        }
                    }
                }
            }
        } else if (then_ctx.stack.depth() > self.stack.depth()) {
            const then_top = then_ctx.stack.peekAtDepth(0);
            const else_top = else_ctx.stack.peekAtDepth(0);
            var is_property = false;
            if (then_top) |top_name| {
                for (self.program.properties) |prop| {
                    if (std.mem.eql(u8, prop.name, top_name)) {
                        is_property = true;
                        break;
                    }
                }
            }

            if (then_top != null and is_property and else_top != null and std.mem.eql(u8, then_top.?, else_top.?) and !std.mem.eql(u8, then_top.?, bind_name) and self.stack.findDepth(then_top.?) != null) {
                try self.stack.push(self.allocator, then_top.?);
                var d: usize = 1;
                while (d < self.stack.depth()) : (d += 1) {
                    if (self.stack.peekAtDepth(d)) |name| {
                        if (std.mem.eql(u8, name, then_top.?)) {
                            try removeStalePropertyAtDepth(self, d);
                            post_endif_drops += 1;
                            break;
                        }
                    }
                }
            } else if (then_top != null and !is_property and else_bindings.len == 0 and !std.mem.eql(u8, then_top.?, bind_name) and self.stack.findDepth(then_top.?) != null) {
                try self.stack.push(self.allocator, then_top.?);
                var d: usize = 1;
                while (d < self.stack.depth()) : (d += 1) {
                    if (self.stack.peekAtDepth(d)) |name| {
                        if (std.mem.eql(u8, name, then_top.?)) {
                            try removeStalePropertyAtDepth(self, d);
                            post_endif_drops += 1;
                            break;
                        }
                    }
                }
            } else {
                if (stale_fallback_adopt) return LowerError.ConditionalReassignsLocalOnlyInNestedConditional;
                try self.stack.push(self.allocator, bind_name);
            }
        } else if (else_ctx.stack.depth() > self.stack.depth()) {
            if (stale_fallback_adopt) return LowerError.ConditionalReassignsLocalOnlyInNestedConditional;
            try self.stack.push(self.allocator, bind_name);
        }

        // Layer C — branch result-depth invariant.
        //
        // The stackMap is the compiler's ONLY model of the stack, so a stackMap
        // that names FEWER slots than the arms physically left is not detectable
        // anywhere downstream: every later operand silently resolves N slots
        // off. That single failure mode produced the whole 2026-08 branch/loop
        // miscompile family -- wrong-but-accepted state continuations at best,
        // and scripts the interpreter rejects outright (locked funds) at worst.
        //
        // What must hold when lowerIf returns: the parent stackMap describes
        // exactly the physical stack. Both arms ended at arm_depth (Layer B
        // above proves they agree), OP_ENDIF changes nothing, and the only
        // physical effect after it is the post_endif_drops stale-slot drops the
        // reconcile emitted. So:
        //
        //     self.stack.depth() + post_endif_drops == arm_depth
        //
        // The naive self.stack.depth() == arm_depth is WRONG -- the reconcile
        // legitimately ROLL/DROPs stale slots out from under the results, which
        // is exactly what post_endif_drops counts.
        //
        // A failure here is always a codegen bug, never a user error. Emits no
        // opcodes: byte-neutral by construction. Same genre as Layer B (#99),
        // added for the same reason.
        const arm_depth = then_ctx.stack.depth();
        if (self.stack.depth() + post_endif_drops != arm_depth) {
            std.log.warn(
                "stack lowering: branch result depth mismatch -- the parent stack " ++
                    "model does not describe the physical stack after OP_ENDIF " ++
                    "(stackMap depth {d} + {d} post-ENDIF drop(s) != arm depth {d}). " ++
                    "The arms leave more physical slots than the compiler recorded, " ++
                    "so every later operand would resolve to the wrong slot and the " ++
                    "script would be wrong or unspendable. binding='{s}'.",
                .{ self.stack.depth(), post_endif_drops, arm_depth, bind_name },
            );
            return LowerError.BranchResultDepthMismatch;
        }

        if (self.stack.peekAtDepth(0)) |top| {
            if (std.mem.eql(u8, top, bind_name) and (then_ctx.leavesSpanOutput() or else_ctx.leavesSpanOutput())) {
                try self.span_outputs.put(self.allocator, bind_name, {});
            }
        }

        self.trackDepth();

        if (then_ctx.max_depth > self.max_depth) self.max_depth = then_ctx.max_depth;
        if (else_ctx.max_depth > self.max_depth) self.max_depth = else_ctx.max_depth;
    }

    // ========================================================================
    // for_loop
    // ========================================================================

    /// Collect every binding name defined anywhere in `bindings`, recursing
    /// into nested if-branches and loop bodies. Mirrors the TS reference
    /// compiler's `collectDeepBindingNames` (05-stack-lower.ts). Used by
    /// `lowerForLoop` to distinguish loop-internal (re)definitions from true
    /// outer-scope refs, so reassigned locals keep flowing through
    /// `lowerIfExpr`'s branch-reassignment reconciliation instead of the
    /// outer-ref protection path.
    fn collectDeepBindingNames(
        allocator: Allocator,
        bindings: []const types.ANFBinding,
        out: *std.StringHashMapUnmanaged(void),
    ) !void {
        for (bindings) |b| {
            try out.put(allocator, b.name, {});
            switch (b.value) {
                .@"if" => |ie| {
                    try collectDeepBindingNames(allocator, ie.then, out);
                    try collectDeepBindingNames(allocator, ie.@"else", out);
                },
                .loop => |lp| {
                    try collectDeepBindingNames(allocator, lp.body, out);
                },
                else => {},
            }
        }
    }

    /// Collect every SSA operand name referenced by a single ANF value,
    /// recursing into nested if-branches and loop bodies. Mirrors the TS
    /// reference compiler's `collectRefs` (05-stack-lower.ts). Used by
    /// `lowerForLoop` to find outer-scope refs used anywhere in the body —
    /// including refs that only occur inside a nested if-branch.
    fn collectValueRefs(
        allocator: Allocator,
        value: types.ANFValue,
        out: *std.StringHashMapUnmanaged(void),
    ) !void {
        switch (value) {
            .load_param => |lp| try out.put(allocator, lp.name, {}),
            .load_prop, .get_state_script => {},
            .load_const => |lc| {
                switch (lc.value) {
                    .string => |s| {
                        if (std.mem.startsWith(u8, s, "@ref:")) {
                            try out.put(allocator, s[5..], {});
                        }
                    },
                    else => {},
                }
            },
            .bin_op => |bop| {
                try out.put(allocator, bop.left, {});
                try out.put(allocator, bop.right, {});
            },
            .unary_op => |uop| try out.put(allocator, uop.operand, {}),
            .call => |c| {
                for (c.args) |arg| try out.put(allocator, arg, {});
            },
            .method_call => |mc| {
                if (mc.object.len > 0) try out.put(allocator, mc.object, {});
                for (mc.args) |arg| try out.put(allocator, arg, {});
            },
            .@"if" => |ie| {
                try out.put(allocator, ie.cond, {});
                for (ie.then) |b| try collectValueRefs(allocator, b.value, out);
                for (ie.@"else") |b| try collectValueRefs(allocator, b.value, out);
            },
            .loop => |lp| {
                for (lp.body) |b| try collectValueRefs(allocator, b.value, out);
            },
            .assert => |a| try out.put(allocator, a.value, {}),
            .update_prop => |up| try out.put(allocator, up.value, {}),
            .check_preimage => |cp| try out.put(allocator, cp.preimage, {}),
            .deserialize_state => |ds| try out.put(allocator, ds.preimage, {}),
            .add_output => |ao| {
                if (ao.satoshis.len > 0) try out.put(allocator, ao.satoshis, {});
                if (ao.preimage.len > 0) try out.put(allocator, ao.preimage, {});
                for (ao.state_values) |sv| {
                    if (sv.len > 0) try out.put(allocator, sv, {});
                }
            },
            .add_raw_output => |aro| {
                if (aro.satoshis.len > 0) try out.put(allocator, aro.satoshis, {});
                if (aro.script_bytes.len > 0) try out.put(allocator, aro.script_bytes, {});
            },
            .add_data_output => |ado| {
                if (ado.satoshis.len > 0) try out.put(allocator, ado.satoshis, {});
                if (ado.script_bytes.len > 0) try out.put(allocator, ado.script_bytes, {});
            },
            .array_literal => |al| {
                for (al.elements) |e| try out.put(allocator, e, {});
            },
            .raw_script => {},
        }
    }

    /// F-0032: which names a binding sequence reads and rebinds, path by path.
    ///
    /// The two arms of an `if` are alternatives: a rebinding in one arm only is
    /// not on every path, and a read in one arm does not see the other arm's
    /// rebinding. A loop body counts as run once, which gives the same three
    /// sets as running it any larger number of times; a loop with a zero count
    /// binds nothing (its reads are still counted, as `collectValueRefs` counts
    /// them).
    const NameFlow = struct {
        /// Read on some path before that path rebinds the name.
        read_first: std.StringHashMapUnmanaged(void) = .empty,
        /// Rebound on every path.
        always_bound: std.StringHashMapUnmanaged(void) = .empty,
        /// Read on some path and not rebound after that read.
        read_last: std.StringHashMapUnmanaged(void) = .empty,

        fn deinit(f: *NameFlow, a: Allocator) void {
            f.read_first.deinit(a);
            f.always_bound.deinit(a);
            f.read_last.deinit(a);
        }

        fn addReads(f: *NameFlow, a: Allocator, refs: *const std.StringHashMapUnmanaged(void)) !void {
            var it = refs.keyIterator();
            while (it.next()) |k| {
                if (!f.always_bound.contains(k.*)) try f.read_first.put(a, k.*, {});
                try f.read_last.put(a, k.*, {});
            }
        }

        /// Append the flow of the code that runs next.
        fn then(f: *NameFlow, a: Allocator, next: *const NameFlow) !void {
            var first_it = next.read_first.keyIterator();
            while (first_it.next()) |k| {
                if (!f.always_bound.contains(k.*)) try f.read_first.put(a, k.*, {});
            }
            var bound_it = next.always_bound.keyIterator();
            while (bound_it.next()) |k| {
                try f.always_bound.put(a, k.*, {});
                _ = f.read_last.remove(k.*);
            }
            var last_it = next.read_last.keyIterator();
            while (last_it.next()) |k| try f.read_last.put(a, k.*, {});
        }

        fn of(a: Allocator, bindings: []const types.ANFBinding) error{OutOfMemory}!NameFlow {
            var flow: NameFlow = .{};
            errdefer flow.deinit(a);
            for (bindings) |b| {
                switch (b.value) {
                    .@"if" => |ie| {
                        var cond: std.StringHashMapUnmanaged(void) = .empty;
                        defer cond.deinit(a);
                        try cond.put(a, ie.cond, {});
                        try flow.addReads(a, &cond);

                        var t = try of(a, ie.then);
                        defer t.deinit(a);
                        var e = try of(a, ie.@"else");
                        defer e.deinit(a);
                        // The arms as one step: reads of either, rebindings of both.
                        var arms: NameFlow = .{};
                        defer arms.deinit(a);
                        for ([_]*const NameFlow{ &t, &e }) |arm| {
                            var first_it = arm.read_first.keyIterator();
                            while (first_it.next()) |k| try arms.read_first.put(a, k.*, {});
                            var last_it = arm.read_last.keyIterator();
                            while (last_it.next()) |k| try arms.read_last.put(a, k.*, {});
                        }
                        var bound_it = t.always_bound.keyIterator();
                        while (bound_it.next()) |k| {
                            if (e.always_bound.contains(k.*)) try arms.always_bound.put(a, k.*, {});
                        }
                        try flow.then(a, &arms);
                    },
                    .loop => |lp| {
                        var body = try of(a, lp.body);
                        defer body.deinit(a);
                        if (lp.count == 0) body.always_bound.clearRetainingCapacity();
                        try flow.then(a, &body);
                    },
                    else => {
                        var refs: std.StringHashMapUnmanaged(void) = .empty;
                        defer refs.deinit(a);
                        try collectValueRefs(a, b.value, &refs);
                        try flow.addReads(a, &refs);
                    },
                }
                try flow.always_bound.put(a, b.name, {});
                _ = flow.read_last.remove(b.name);
            }
            return flow;
        }
    };

    /// F-0032: for each of `names`, one more than the index of the last of
    /// `bindings` that rebinds it on every path, or 0 when none does.
    fn lastRebinds(
        allocator: Allocator,
        names: *const std.StringHashMapUnmanaged(void),
        bindings: []const types.ANFBinding,
        out: *std.StringHashMapUnmanaged(usize),
    ) !void {
        if (names.count() == 0) return;
        var names_it = names.keyIterator();
        while (names_it.next()) |k| try out.put(allocator, k.*, 0);
        for (bindings, 0..) |_, i| {
            var f = try NameFlow.of(allocator, bindings[i .. i + 1]);
            defer f.deinit(allocator);
            var bound_it = f.always_bound.keyIterator();
            while (bound_it.next()) |k| {
                if (out.getPtr(k.*)) |last| last.* = i + 1;
            }
        }
    }

    /// F-0032: the names whose LAST read in a loop body can consume the value
    /// the lap ends with: the read is not followed by a rebinding on some path.
    ///
    /// The last-use map knows nothing past the end of the body, so that read
    /// ROLLs the slot away. When the next lap or the code after the loop still
    /// reads the name, it finds the slot of an EARLIER value under the same
    /// name: `for (i<2) { acc = step + i; w = w + acc; } assert(acc === e)`
    /// checked `e` against the value `acc` had before the loop, byte-identically
    /// in all seven tiers. `LoopTask` keeps such a slot when the value is live
    /// at the end of the lap.
    ///
    /// `x + x` is left out: a name read by both operands is copied for each of
    /// them, so its slot survives anyway.
    fn lastReadsReachingEnd(
        allocator: Allocator,
        body: []const types.ANFBinding,
        out: *std.StringHashMapUnmanaged(void),
    ) !void {
        var decided: std.StringHashMapUnmanaged(void) = .empty;
        defer decided.deinit(allocator);
        var i = body.len;
        while (i > 0) {
            i -= 1;
            var f = try NameFlow.of(allocator, body[i .. i + 1]);
            defer f.deinit(allocator);
            const copied = switch (body[i].value) {
                .bin_op => |bop| std.mem.eql(u8, bop.left, bop.right),
                else => false,
            };
            var last_it = f.read_last.keyIterator();
            while (last_it.next()) |k| {
                if (!copied and !decided.contains(k.*)) try out.put(allocator, k.*, {});
            }
            var bound_it = f.always_bound.keyIterator();
            while (bound_it.next()) |k| try decided.put(allocator, k.*, {});
            try collectValueRefs(allocator, body[i].value, &decided);
        }
    }

    /// Collect the locals a loop body REBINDS and then READS AGAIN in the same
    /// iteration. Mirrors the TS reference compiler's
    /// `collectLoopCarriedRebinds` (05-stack-lower.ts).
    ///
    /// `computeLastUses` maps a name to the MAXIMUM index that references it,
    /// so for a body like
    ///
    ///     t3   = acc + step     (index 1 — reads the value carried in)
    ///     acc  = @ref:t3        (index 2 — rebinds: renames t3's slot to acc)
    ///     t4   = wacc + acc     (index 3 — reads the value just rebound)
    ///
    /// `acc` gets last-use 3. Index 1 is therefore NOT a last use and copies
    /// (PICK) instead of consuming, leaving the incoming slot on the stack
    /// under the same name as the rebound one; index 3 then IS the last use,
    /// and findDepth resolves to the topmost match — so it consumes the
    /// UPDATED value and leaves the dead incoming one. The next iteration
    /// reads that dead slot, and every iteration recomputes from the pre-loop
    /// value: `for (let i = 0n; i < N; i++) { acc = acc + step; wacc = wacc +
    /// acc; }` produced `wacc = step*N` where the source says
    /// `step*N*(N+1)/2` — silently in a stateless contract, and as a
    /// permanently unspendable UTXO in a stateful one (the covenant commits to
    /// a continuation the SDK never builds). `outer_refs` does not cover it:
    /// `acc` is excluded there precisely because the body binds it.
    ///
    /// The value these names hold at the end of an iteration is live at the
    /// start of the next one, so `lowerForLoop` protects them from consumption
    /// exactly like an outer ref. The incoming slot each rebinding shadows is
    /// left behind and drained with the rest of the frame at method exit — a
    /// name always resolves to its newest slot, so the reads stay correct.
    ///
    /// Both halves of the predicate are load-bearing:
    ///   - read BEFORE the first rebinding: the name is carried IN from the
    ///     enclosing scope, rather than being a body-private temp that merely
    ///     happens to be read after it is bound;
    ///   - read AFTER the last rebinding: without it the rebound value is dead
    ///     at the end of the iteration and consuming it is correct. This is
    ///     what keeps every shipped accumulator (`sum = sum + i`, `off = off +
    ///     len`) byte-for-byte unchanged.
    ///
    /// NESTED loops: the scan runs over `flattenNestedLoopBodies(body)`, not
    /// over `body` itself. A name rebound only inside an INNER loop is bound
    /// at no top-level index of the outer body, so the raw scan classified it
    /// as neither an outer ref (`collectDeepBindingNames` excludes it — the
    /// body does bind it, deeply) nor a carried rebind, and the outer loop
    /// never marked it live. The inner loop's final iteration then consumed
    /// it, because `used_after_loop` asks the enclosing scope and the
    /// enclosing scope had not been told either, so every outer iteration
    /// restarted from the slot the previous one left behind:
    /// `for (i<2) { for (j<2) { acc = acc + step; wacc = wacc + acc; } }` with
    /// step = 3 produced `wacc = 24` where the source says 30. Splicing the
    /// inner body in at the loop's position preserves the read/rebind/read
    /// ordering the inner level already sees, so the outer level draws the
    /// same conclusion.
    fn collectLoopCarriedRebinds(
        allocator: Allocator,
        body: []const types.ANFBinding,
        out: *std.StringHashMapUnmanaged(void),
    ) !void {
        var flat_buf: std.ArrayListUnmanaged(types.ANFBinding) = .empty;
        defer flat_buf.deinit(allocator);
        try flattenNestedLoopBodies(allocator, body, &flat_buf);
        const flat = flat_buf.items;

        var first_bind: std.StringHashMapUnmanaged(usize) = .empty;
        defer first_bind.deinit(allocator);
        var last_bind: std.StringHashMapUnmanaged(usize) = .empty;
        defer last_bind.deinit(allocator);
        for (flat, 0..) |binding, i| {
            if (!first_bind.contains(binding.name)) {
                try first_bind.put(allocator, binding.name, i);
            }
            try last_bind.put(allocator, binding.name, i);
        }

        var read_before: std.StringHashMapUnmanaged(void) = .empty;
        defer read_before.deinit(allocator);
        var read_after: std.StringHashMapUnmanaged(void) = .empty;
        defer read_after.deinit(allocator);
        for (flat, 0..) |binding, i| {
            var refs: std.StringHashMapUnmanaged(void) = .empty;
            defer refs.deinit(allocator);
            try collectValueRefs(allocator, binding.value, &refs);
            var it = refs.iterator();
            while (it.next()) |entry| {
                const ref = entry.key_ptr.*;
                if (first_bind.get(ref)) |first| {
                    if (i < first) try read_before.put(allocator, ref, {});
                }
                if (last_bind.get(ref)) |last| {
                    if (i > last) try read_after.put(allocator, ref, {});
                }
            }
        }

        var before_it = read_before.iterator();
        while (before_it.next()) |entry| {
            const ref = entry.key_ptr.*;
            if (read_after.contains(ref)) try out.put(allocator, ref, {});
        }
    }

    /// Append `body` to `out` with every nested `loop` binding — and every `if`
    /// binding — replaced, in place, by its own (recursively flattened) body.
    ///
    /// Only `collectLoopCarriedRebinds` uses this, and only to order reads
    /// against rebindings. Neither replaced binding contributes a stack slot
    /// that predicate reasons about, so dropping it loses nothing; splicing the
    /// sub-body in at its position is what lets an enclosing loop see a
    /// rebinding one level down.
    ///
    /// `if` arms ARE spliced, in `then ++ else` order, even though they are
    /// alternatives rather than a sequence. The predicate asks only "is this
    /// name read, then rebound, then read again", and treating the arms as a
    /// sequence can only ADD names to the carried set, never remove one —
    /// conservative in the safe direction. Without it a local rebound ONLY
    /// inside an `if` arm was bound at no index the predicate could see:
    /// neither an outer ref (`collectDeepBindingNames` excludes it, since the
    /// body does bind it, deeply) nor a carried rebind. The loop consumed it
    /// and the next iteration had nothing to read, so
    /// `for (i<2) { if (i<5) { acc = acc + step; } wacc = wacc + acc; }` was
    /// REJECTED outright with `Value 'acc' not found on stack` — the loud face
    /// of the same gap the merged-local protection in `lowerIfExprImpl` fixes
    /// silently at K>=2.
    ///
    /// The `if` binding itself is NOT re-appended after its arms. Appending it
    /// would count the arms' reads a second time at an index past every arm
    /// rebinding, making a local that BOTH arms rebind look "read after its
    /// last rebinding" — which protected a K=1 alias that must stay consumable.
    ///
    /// A body with no nested loop and no `if` is appended entry-for-entry
    /// unchanged, which is what makes this byte-neutral for every flat loop.
    fn flattenNestedLoopBodies(
        allocator: Allocator,
        body: []const types.ANFBinding,
        out: *std.ArrayListUnmanaged(types.ANFBinding),
    ) !void {
        for (body) |binding| {
            switch (binding.value) {
                .loop => |lp| try flattenNestedLoopBodies(allocator, lp.body, out),
                .@"if" => |ie| {
                    try flattenNestedLoopBodies(allocator, ie.then, out);
                    try flattenNestedLoopBodies(allocator, ie.@"else", out);
                },
                else => try out.append(allocator, binding),
            }
        }
    }

    /// `lowerForLoop` up to its first iteration (N-264): returns the task
    /// that unrolls the loop, running a body binding that lowers a nested body
    /// (if / inlined call / inner loop) as a child task.
    fn startLoopTask(self: *LowerCtx, bind_name: []const u8, fl_value: types.ANFForLoop) LowerError!LowerTask {
        const t = try self.allocator.create(LoopTask);
        t.* = .{ .ctx = self, .bind_name = bind_name, .fl = fl_value };
        errdefer t.destroy();
        const fl = &t.fl;
        var body_binding_names: std.StringHashMapUnmanaged(void) = .empty;
        defer body_binding_names.deinit(self.allocator);
        for (fl.body_bindings) |binding| {
            try body_binding_names.put(self.allocator, binding.name, {});
        }

        // Names (re)defined anywhere inside the loop body, nested if-branches
        // and nested loops included. A name the body itself binds is NOT an
        // outer ref — reassigned locals (e.g. `off = off + ...` inside an if)
        // flow through lowerIfExpr's branch-reassignment reconciliation, not
        // through the outer-ref protection here.
        var deep_body_names: std.StringHashMapUnmanaged(void) = .empty;
        defer deep_body_names.deinit(self.allocator);
        try collectDeepBindingNames(self.allocator, fl.body_bindings, &deep_body_names);

        // Collect ALL outer-scope refs used anywhere in the body — including
        // refs that only occur inside a nested if-branch (collectValueRefs
        // recurses). The previous top-level-only scan (top-level load_param +
        // top-level load_const @ref) missed nested references: a const defined
        // before the loop and referenced only inside an if-branch was consumed
        // by the first iteration, making iteration 2 fail with
        // "Value 'X' not found on stack".
        var all_refs: std.StringHashMapUnmanaged(void) = .empty;
        defer all_refs.deinit(self.allocator);
        for (fl.body_bindings) |binding| {
            try collectValueRefs(self.allocator, binding.value, &all_refs);
        }

        const outer_refs = &t.outer_refs;
        var all_refs_it = all_refs.iterator();
        while (all_refs_it.next()) |entry| {
            const ref = entry.key_ptr.*;
            if (!std.mem.eql(u8, ref, fl.var_name) and !deep_body_names.contains(ref)) {
                try outer_refs.put(self.allocator, ref, {});
            }
        }
        // An inlined helper's caller-scope reads are outer refs of the body
        // too (see extendLastUsesForHelpers): the next iteration reads them.
        var helper_uses: std.StringHashMapUnmanaged(usize) = .empty;
        defer helper_uses.deinit(self.allocator);
        try self.extendLastUsesForHelpers(fl.body_bindings, &helper_uses);
        var hu_it = helper_uses.keyIterator();
        while (hu_it.next()) |k| {
            const ref = k.*;
            if (!std.mem.eql(u8, ref, fl.var_name) and !deep_body_names.contains(ref)) {
                try outer_refs.put(self.allocator, ref, {});
            }
        }

        // A local the body REBINDS and then READS AGAIN in the same iteration
        // is carried across iterations through the rebound slot, so it must
        // survive the body exactly like an outer ref. `deep_body_names` above
        // excludes it precisely because the body binds it — which is what made
        // the updated value consumable. See `collectLoopCarriedRebinds`.
        var carried_rebinds: std.StringHashMapUnmanaged(void) = .empty;
        defer carried_rebinds.deinit(self.allocator);
        try collectLoopCarriedRebinds(self.allocator, fl.body_bindings, &carried_rebinds);
        var carried_it = carried_rebinds.iterator();
        while (carried_it.next()) |entry| {
            const ref = entry.key_ptr.*;
            if (!std.mem.eql(u8, ref, fl.var_name)) {
                try outer_refs.put(self.allocator, ref, {});
            }
        }

        // F-0032: the body's rebound locals whose value is still read once a lap
        // ends, by the next lap (`live_mid`) or after the last one
        // (`live_final`). What the enclosing scope reads is asked precisely: a
        // read that comes after a rebinding there does not see this loop's value.
        {
            var flow = try NameFlow.of(self.allocator, fl.body_bindings);
            defer flow.deinit(self.allocator);
            const enclosing = self.scope_bindings;
            var after = try NameFlow.of(self.allocator, enclosing[@min(self.current_idx + 1, enclosing.len)..]);
            defer after.deinit(self.allocator);
            var deep_it = deep_body_names.keyIterator();
            while (deep_it.next()) |k| {
                const name = k.*;
                if (std.mem.eql(u8, name, fl.var_name)) continue;
                const live_past_enclosing = (if (self.live_at_end) |live| live.contains(name) else false) or
                    (if (self.last_uses.get(name)) |lu| lu >= enclosing.len else false);
                const read_after_loop = after.read_first.contains(name) or
                    (!after.always_bound.contains(name) and live_past_enclosing);
                if (read_after_loop) try t.live_final.put(self.allocator, name, {});
                if (read_after_loop or flow.read_first.contains(name)) {
                    try t.live_mid.put(self.allocator, name, {});
                }
            }
            try lastRebinds(self.allocator, &t.live_mid, fl.body_bindings, &t.end_of_mid_lap);
            try lastRebinds(self.allocator, &t.live_final, fl.body_bindings, &t.end_of_final_lap);
            try lastReadsReachingEnd(self.allocator, fl.body_bindings, &t.reaching);
            // A name `collectLoopCarriedRebinds` already protects keeps the slot
            // each rebinding shadows, as it always did. For the others the
            // superseded slot is dropped at the rebinding, so that a later `if`
            // cannot pick a stale copy. An arm goes on holding the name as often
            // as its parent does: the reconcile in `lowerIfTail` counts
            // same-named slots.
            var reaching_it = t.reaching.keyIterator();
            while (reaching_it.next()) |k| {
                const name = k.*;
                if (outer_refs.contains(name)) continue;
                if (!t.live_final.contains(name) and !(fl.count > 1 and t.live_mid.contains(name))) continue;
                const held = if (self.parent_counts) |pc| pc.get(name) orelse 0 else 0;
                try t.drop_superseded.put(self.allocator, name, @max(1, held));
            }
        }

        // F-081: an outer array_literal binding is metadata only — its
        // ELEMENTS are the stack slots. Protecting the array name protects
        // nothing, so the first iteration consumed the elements and the
        // second failed. Protect the elements themselves. The snapshot's
        // slices are borrowed from `self.array_elements`; one that is dropped
        // while the body lowers stays allocated (see `retired_elements`).
        t.outer_arrays = try self.array_elements.clone(self.allocator);
        const outer_arrays = &t.outer_arrays;
        {
            var array_refs: std.ArrayListUnmanaged([]const u8) = .empty;
            defer array_refs.deinit(self.allocator);
            var or_it = outer_refs.iterator();
            while (or_it.next()) |entry| try array_refs.append(self.allocator, entry.key_ptr.*);
            for (array_refs.items) |ref| {
                if (outer_arrays.get(ref)) |elems| {
                    for (elems) |e| try outer_refs.put(self.allocator, e, {});
                }
            }
        }

        const saved_local_bindings = self.local_bindings;
        const saved_force_copy_bindings = self.force_copy_bindings;
        self.local_bindings = try cloneVoidMap(self.allocator, saved_local_bindings);
        self.force_copy_bindings = try cloneVoidMap(self.allocator, saved_force_copy_bindings);
        t.saved = .{ .local_bindings = saved_local_bindings, .force_copy_bindings = saved_force_copy_bindings };
        var body_name_it = body_binding_names.iterator();
        while (body_name_it.next()) |entry| {
            try self.local_bindings.put(self.allocator, entry.key_ptr.*, {});
        }

        // The enclosing binding index of this loop, captured before the
        // per-iteration body lowering clobbers `current_idx`. Combined with the
        // enclosing scope's last-use map (still live in `self.last_uses` on
        // entry), it tells us whether an outer ref is still needed AFTER the
        // loop. Zig threads the enclosing index / last-use map implicitly via
        // the shared LowerCtx (unlike the TS reference, which passes them as
        // explicit params to lowerLoop).
        t.loop_binding_index = self.current_idx;

        return .{ .loop = t };
    }


    // ========================================================================
    // add_output / add_raw_output
    // ========================================================================

    fn lowerAddOutput(self: *LowerCtx, bind_name: []const u8, ao: types.ANFAddOutput) !void {
        const output_operands = try std.mem.concat(
            self.allocator,
            []const u8,
            &.{ &.{ao.satoshis}, ao.state_values },
        );
        defer self.allocator.free(output_operands);

        var state_prop_count: usize = 0;
        for (self.program.properties) |prop| {
            if (!prop.readonly) state_prop_count += 1;
        }

        try self.bringToTop("_codePart", false);
        // Append the OP_RETURN separator only when there is a state section for
        // it to separate. R-010: with zero mutable properties the SDK's
        // getLockingScript emits the bare code and stops, so a separator here
        // would make the continuation output one byte longer than the script
        // the SDK deploys.
        if (state_prop_count > 0) {
            try self.emitPushData(&.{0x6a});
            try self.stack.push(self.allocator, null);
            try self.emitOp(.op_cat);
            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.stack.push(self.allocator, null);
        }
        self.trackDepth();

        var state_index: usize = 0;
        for (self.program.properties) |prop| {
            if (prop.readonly) continue;
            if (state_index >= ao.state_values.len or state_index >= state_prop_count) break;
            const value_ref = ao.state_values[state_index];
            state_index += 1;

            try self.bringToTopOperand(value_ref, output_operands);
            // N-045: a fixed-width byte value must have its declared width.
            try self.emitFixedWidthCheck(prop.type_info);
            if (isNumericStateType(prop.type_info)) {
                const width: i64 = if (prop.type_info == .boolean) 1 else 8;
                try self.emitPushInt(width);
                try self.stack.push(self.allocator, null);
                try self.emitOp(.op_num2bin);
                _ = self.stack.pop();
            } else if (isVariableLengthStateType(prop.type_info)) {
                try self.emitPushDataEncode();
            }
            // Fixed-width byte types (PubKey, Addr, Ripemd160, Sha256, Point,
            // P256Point, P384Point) are already byte sequences and used as-is.

            _ = self.stack.pop();
            _ = self.stack.pop();
            try self.emitOp(.op_cat);
            try self.stack.push(self.allocator, null);
        }

        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitVarintEncoding();
        try self.emitOp(.op_swap);
        const script_len = self.stack.pop();
        const script = self.stack.pop();
        try self.stack.push(self.allocator, script_len);
        try self.stack.push(self.allocator, script);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        self.trackDepth();

        try self.bringToTopOperand(ao.satoshis, output_operands);
        try self.emitPushInt(8);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        try self.emitOp(.op_swap);
        const satoshis = self.stack.pop();
        const script_with_len = self.stack.pop();
        try self.stack.push(self.allocator, satoshis);
        try self.stack.push(self.allocator, script_with_len);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }

    fn lowerAddRawOutput(self: *LowerCtx, bind_name: []const u8, aro: types.ANFAddRawOutput) !void {
        try self.bringToTopOperand(aro.script_bytes, &.{ aro.satoshis, aro.script_bytes });
        try self.emitOp(.op_size);
        try self.stack.push(self.allocator, null);
        try self.emitVarintEncoding();
        try self.emitOp(.op_swap);
        const script_len = self.stack.pop();
        const script = self.stack.pop();
        try self.stack.push(self.allocator, script_len);
        try self.stack.push(self.allocator, script);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, null);
        self.trackDepth();

        try self.bringToTopOperand(aro.satoshis, &.{ aro.satoshis, aro.script_bytes });
        try self.emitPushInt(8);
        try self.stack.push(self.allocator, null);
        try self.emitOp(.op_num2bin);
        _ = self.stack.pop();
        try self.emitOp(.op_swap);
        const satoshis = self.stack.pop();
        const script_with_len = self.stack.pop();
        try self.stack.push(self.allocator, satoshis);
        try self.stack.push(self.allocator, script_with_len);
        try self.emitOp(.op_cat);
        _ = self.stack.pop();
        _ = self.stack.pop();
        try self.stack.push(self.allocator, bind_name);
        self.trackDepth();
    }
};

// ============================================================================
// OP_PUSH_TX on-chain signature derivation (BUG-100 fix)
// ============================================================================
//
// The insecure legacy checkPreimage accepted a witness signature over the real
// spending transaction and checked it against pubkey G, never reading the pushed
// preimage — so the preimage was decoupled from the tx. This derives the ECDSA
// signature FROM the preimage on-chain (Any-S: nonce k=1 so r = Gx, signing key
// d = Gx^-1 mod n so r*d == 1, giving s = z + 1 mod n for z = hash256(preimage);
// branchless low-S; DER from the minimal script-number form, split by
// SIZE OP_0NOTEQUAL OP_SPLIT; pubkey 038ff83d...9218 = d*G; C=1, ports #170,
// original design brendan-elas, #167), so OP_CHECKSIG passes only when
// hash256(preimage) equals the real tx sighash. 422 bytes; `@bindingVariant
// all` selects a 376-byte form.
//
// The construction compiles to a FIXED byte sequence identical across all seven
// tiers; it is the canonical output of the TypeScript reference
// (packages/runar-compiler/src/passes/oppushtx-codegen.ts). Emitted as a single
// opaque raw_bytes op (peephole barrier). The cross-tier conformance suite
// guards that this constant matches every other tier byte-for-byte.
const check_preimage_binding_hex = "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad";

// The `@bindingVariant all` blob (376 bytes; ports #170): s = z + 1 with no
// mod-n and no low-S fixup, so it is only spendable when the spending tx has
// nVersion > 1. Same C=1 key and tail as the default.
const check_preimage_binding_all_hex = "76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e8b82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad";

// The frozen binding hex above ends with `0141` (OP_DATA_1 SIGHASH_ALL|FORKID)
// immediately before this fixed G-pubkey tail. Issue #123: a non-default
// @sighash mode swaps only that single push (`0141` -> `01<flag>`), leaving the
// tail intact — byte-for-byte matching the TS reference. Mirrors Go's
// checkPreimageSighashTail (compilers/go/codegen/oppushtx.go).
const check_preimage_sighash_tail = "7e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad";

// ============================================================================
// Public API
// ============================================================================

/// The constructor is no spend method whatever its flag says: an `--ir` file can
/// mark it `isPublic: true`, and it must not get a dispatch arm. By name, as in
/// the peer tiers (stack.go `LowerToStack`).
fn isSpendMethod(method: types.ANFMethod) bool {
    return method.is_public and !std.mem.eql(u8, method.name, "constructor");
}

/// Refuse a method that uses the array a private method returned.
///
/// An array has no stack slot: only the body that builds it knows the names of its
/// elements. Such a call used to reach checkMultiSig when a temporary of the caller
/// happened to have the name of an array in the helper, which could be another array
/// than the returned one: the wrong keys could sign. A call whose result is ignored
/// is legal.
fn refuseReturnedArrays(allocator: Allocator, program: types.ANFProgram) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();

    // The private methods whose last binding is an array. Repeated until it
    // stops growing, for a method that returns the result of another one.
    var returning: NameSet = .empty;
    while (true) {
        const size = returning.count();
        for (program.methods) |m| {
            if (m.is_public or std.mem.eql(u8, m.name, "constructor") or returning.contains(m.name)) continue;
            if (try endsInArray(a, methodBindings(m), &returning)) try returning.put(a, m.name, {});
        }
        if (returning.count() == size) break;
    }
    if (returning.count() == 0) return;

    // N-264: explicit work lists, here and in endsInArray, not recursion.
    const Work = struct {
        method: []const u8,
        body: []const types.ANFBinding,
        /// Binding -> the private method whose array it is.
        results: std.StringHashMapUnmanaged([]const u8),
    };
    var work: std.ArrayListUnmanaged(Work) = .empty;
    var i = program.methods.len;
    while (i > 0) {
        i -= 1;
        const m = program.methods[i];
        if (isSpendMethod(m)) try work.append(a, .{ .method = m.name, .body = methodBindings(m), .results = .empty });
    }
    var seen: NameSet = .empty;
    while (work.pop()) |next| {
        var results = next.results;
        for (next.body) |b| {
            if (results.count() > 0) {
                var refs: NameSet = .empty;
                try LowerCtx.collectValueRefs(a, b.value, &refs);
                var it = refs.keyIterator();
                while (it.next()) |ref| {
                    const helper = results.get(ref.*) orelse continue;
                    setReturnedArrayDiag(next.method, helper);
                    return LowerError.ReturnedArrayUsed;
                }
            }
            _ = results.remove(b.name);
            switch (b.value) {
                .@"if" => |ie| {
                    try work.append(a, .{ .method = next.method, .body = ie.then, .results = try results.clone(a) });
                    try work.append(a, .{ .method = next.method, .body = ie.@"else", .results = try results.clone(a) });
                    if (try helperArrayAtEnd(a, b.value, &returning)) |helper| try results.put(a, b.name, helper);
                },
                .loop => |lp| try work.append(a, .{ .method = next.method, .body = lp.body, .results = try results.clone(a) }),
                .method_call => |mc| {
                    if (returning.contains(mc.method)) try results.put(a, b.name, mc.method);
                    const callee = findPrivateMethod(program.methods, mc.method) orelse continue;
                    if ((try seen.getOrPut(a, callee.name)).found_existing) continue;
                    try work.append(a, .{ .method = callee.name, .body = methodBindings(callee), .results = .empty });
                },
                else => {},
            }
        }
    }
}

/// The private method whose array is the value of an arm of `value`, as in
/// `c ? this.mk() : [a, b]`. `a` is an arena.
fn helperArrayAtEnd(a: Allocator, value: types.ANFValue, returning: *const NameSet) Allocator.Error!?[]const u8 {
    var work: std.ArrayListUnmanaged(types.ANFValue) = .empty;
    try work.append(a, value);
    while (work.pop()) |next| switch (next) {
        .method_call => |mc| if (returning.contains(mc.method)) return mc.method,
        .@"if" => |ie| for ([_][]const types.ANFBinding{ ie.@"else", ie.then }) |arm| {
            if (arm.len > 0) try work.append(a, arm[arm.len - 1].value);
        },
        else => {},
    };
    return null;
}

/// Whether the last binding of `body` can be an array; `returning` are the
/// methods that return one. `a` is an arena.
fn endsInArray(a: Allocator, body: []const types.ANFBinding, returning: *const NameSet) Allocator.Error!bool {
    // The bindings of a body up to one of them; the body is an arm of the last
    // binding of `up`.
    const Position = struct { body: []const types.ANFBinding, up: ?*const @This() };
    var work: std.ArrayListUnmanaged(Position) = .empty;
    try work.append(a, .{ .body = body, .up = null });
    var seen: std.AutoHashMapUnmanaged(*const types.ANFBinding, void) = .empty;
    while (work.pop()) |popped| {
        if (popped.body.len == 0) continue;
        const last = &popped.body[popped.body.len - 1];
        if ((try seen.getOrPut(a, last)).found_existing) continue;
        switch (last.value) {
            .array_literal => return true,
            .method_call => |mc| if (returning.contains(mc.method)) return true,
            .@"if" => |ie| {
                const at = try a.create(Position);
                at.* = popped;
                try work.append(a, .{ .body = ie.then, .up = at });
                try work.append(a, .{ .body = ie.@"else", .up = at });
            },
            .load_const => {
                const target = LowerCtx.refTarget(last.value) orelse continue;
                var scope: ?*const Position = &popped;
                search: while (scope) |s| : (scope = s.up) {
                    var end = s.body.len - 1;
                    while (end > 0) : (end -= 1) {
                        if (!std.mem.eql(u8, s.body[end - 1].name, target)) continue;
                        try work.append(a, .{ .body = s.body[0..end], .up = s.up });
                        break :search;
                    }
                }
            },
            else => {},
        }
    }
    return false;
}

threadlocal var returned_array_buf: [1024]u8 = undefined;
threadlocal var returned_array_len: usize = 0;

fn setReturnedArrayDiag(method: []const u8, helper: []const u8) void {
    const msg = std.fmt.bufPrint(&returned_array_buf, "method '{s}' uses the array that private method '{s}' returns, " ++
        "but the elements of a returned array are not known at compile time: build the array in the method that uses it", .{ method, helper }) catch {
        returned_array_len = 0;
        return;
    };
    returned_array_len = msg.len;
}

/// The sentence recorded by the last `ReturnedArrayUsed` refusal on this thread.
pub fn returnedArrayDiag() []const u8 {
    if (returned_array_len == 0) return "a method uses the array that a private method returns";
    return returned_array_buf[0..returned_array_len];
}

/// Lower an ANF program to Stack IR.
///
/// Each public method is lowered into its own StackMethod. The multi-method
/// dispatch table is added at emit time (in emit.zig), matching the TS
/// reference compiler's pipeline. This keeps the dispatch-table opcodes
/// outside the peephole optimization window so that `OP_DUP, OP_0,
/// OP_NUMEQUAL, OP_IF, OP_DROP` dispatch entries are not folded into
/// `OP_DUP, OP_NOT, OP_IF, OP_DROP` (which is semantically equivalent
/// but byte-divergent from the canonical TS output).
pub fn lower(allocator: Allocator, program: types.ANFProgram) !types.StackProgram {
    try refuseReturnedArrays(allocator, program);

    var methods = std.ArrayListUnmanaged(types.StackMethod).empty;
    defer methods.deinit(allocator);
    var owned_push_data = std.ArrayListUnmanaged([]u8).empty;
    defer owned_push_data.deinit(allocator);

    // R-010: decide ONCE, before lowering anything, whether this contract
    // authenticates a `_codePart` witness. The predicate is exactly the one
    // `setupMethodStack` uses to push the implicit `_codePart` slot, so the
    // emitter's offset-1 separator and `emitCodePartAuthentication` can never
    // disagree about which layout a method was lowered for.
    var script_level_code_separator = false;
    for (program.methods) |method| {
        if (!isSpendMethod(method)) continue;
        if (methodUsesCodePartFull(methodBindings(method), program.properties, program.methods)) {
            script_level_code_separator = true;
            break;
        }
    }

    for (program.methods) |method| {
        if (!isSpendMethod(method)) continue;

        var ctx = LowerCtx.init(allocator, program);
        defer ctx.deinit();

        try setupMethodStack(&ctx, program, method);
        ctx.copy_ref_aliases = false;
        ctx.slots_read_by_position = try reachesRawScriptInput(allocator, method, program.methods);
        ctx.script_level_code_separator = script_level_code_separator;

        // W3 / BoolBamboozle: a public method's `boolean` parameters arrive
        // from the unlocking script as arbitrary bytes. Pin each of them to the
        // ABI domain {empty, 0x01} before a single body opcode runs — see
        // `emitBooleanParamGate`. Constructor args are baked into the locking
        // script by the assembler, never pushed by a spender, so only public
        // methods need the gate (and `lower` only visits public ones anyway).
        //
        // #180 / #213: likewise pin each fixed-width parameter to its declared
        // width (see `emitFixedWidthParamGate` / `paramNeedsWidthGate`). One
        // loop, in declaration order, so every tier and the Lean model agree
        // on the order.
        for (method.params) |param| {
            if (paramIsBoolean(param)) {
                try ctx.emitBooleanParamGate(param.name);
            } else if (try paramNeedsWidthGate(allocator, param, method, program.methods)) {
                try ctx.emitFixedWidthParamGate(param.name, paramRunarType(param));
            }
        }

        // Use body or bindings (whichever is populated)
        const bindings = if (method.body.len > 0) method.body else method.bindings;
        // F-0048: only a method holding a recordable call pays for the walk.
        if (holdsGetStateScript(bindings)) {
            var none: NameSet = .empty;
            try recordConsumableStateProps(allocator, bindings, &none, program.properties, program.methods, &ctx.gss_consumable);
        }
        try ctx.lowerBindings(bindings, method.is_public);
        // CLEANSTACK: drop excess items left below the top-of-stack boolean.
        // cleanupExcessStack() is a no-op when depth <= 1, so running it for
        // every public method also fixes all-readonly stateful methods.
        if (method.is_public) {
            try ctx.cleanupExcessStack();
        }
        // F-0815: the static depth check every peer tier runs at this point
        // (after the CLEANSTACK cleanup), with their sentence.
        if (ctx.max_depth > MAX_STACK_DEPTH) {
            setStackDepthDiag(method.name, ctx.max_depth);
            return LowerError.MaxStackDepthExceeded;
        }
        // F-0529: this used to append OP_1, which made such a method spendable
        // by anyone. Both the source and the --ir path refuse it before here
        // (N-071); a direct caller of `lower` has no other guard.
        if (!endsWithAssert(bindings) and !endsWithTerminalRawScript(bindings)) {
            return LowerError.PublicMethodMissingTerminalAssert;
        }

        const flat = try ctx.flattenStream(allocator);
        const instructions = flat.insts;
        const src_locs = flat.locs;
        try methods.append(allocator, .{
            .name = method.name,
            .instructions = instructions,
            .max_stack_depth = ctx.max_depth,
            .instruction_source_locs = src_locs,
            .needs_code_separator = script_level_code_separator,
        });
        try owned_push_data.appendSlice(allocator, ctx.owned_push_data.items);
        ctx.owned_push_data.deinit(allocator);
        ctx.owned_push_data = .empty;
    }

    pinCodePartLength(methods.items, program.properties);

    return .{
        .methods = try allocator.dupe(types.StackMethod, methods.items),
        .contract_name = program.contract_name,
        .properties = program.properties,
        .constructor_params = program.constructor.params,
        .owned_push_data = try allocator.dupe([]u8, owned_push_data.items),
    };
}

/// Baked value width, in bytes, of every fixed-size constructor-arg type.
/// Mirrors the `raw`-encoded entries of the shared STATE_FIELD_WIDTHS table.
fn constructorSlotValueBytes(type_name: []const u8) ?i64 {
    if (std.mem.eql(u8, type_name, "PubKey")) return 33;
    if (std.mem.eql(u8, type_name, "Sha256")) return 32;
    if (std.mem.eql(u8, type_name, "Addr")) return 20;
    if (std.mem.eql(u8, type_name, "Ripemd160")) return 20;
    if (std.mem.eql(u8, type_name, "Point")) return 64;
    if (std.mem.eql(u8, type_name, "P256Point")) return 64;
    if (std.mem.eql(u8, type_name, "P384Point")) return 96;
    return null;
}

/// Byte length of the push header `encodePushData` puts in front of an N-byte
/// payload: the length byte itself up to 75, then OP_PUSHDATA1 / 2 / 4.
fn pushHeaderLen(value_bytes: i64) i64 {
    if (value_bytes <= 75) return 1;
    if (value_bytes <= 0xff) return 2;
    if (value_bytes <= 0xffff) return 3;
    return 5;
}

/// Deploy-time byte GROWTH of the single OP_0 placeholder a constructor slot
/// of this type occupies in the template, or null when the type has no
/// compile-time width.
///
/// Mirrors the SDK's `encodeArg`: a fixed-size data type bakes as
/// `<push header><N value bytes>` over a 1-byte placeholder, so it grows the
/// script by `pushHeaderLen(N) + N - 1`.
///
/// The header is NOT always one byte, and this function used to assume it was.
/// `P384Point` is 96 bytes — past the 75-byte direct-push ceiling — so the SDK
/// bakes it through OP_PUSHDATA1 as `4c 60 || <96>` and it grows the script by
/// 97, not 96. Under-counting by one emits an `exact` pin one byte short, and
/// every honest spend of such a contract fails OP_VERIFY with the funds already
/// locked. Deriving the header from the width keeps the next type above 75
/// bytes from repeating that silently.
///
/// A boolean bakes as one OP_TRUE/OP_0 opcode byte, the same width as the
/// placeholder, so it grows the script by nothing. `bigint` (minimally-encoded
/// Script number) and `ByteString` (arbitrary-length data push) depend on the
/// VALUE, which the compiler never sees.
fn constructorSlotGrowth(type_name: []const u8) ?i64 {
    if (std.mem.eql(u8, type_name, "boolean")) return 0;
    const value_bytes = constructorSlotValueBytes(type_name) orelse return null;
    return pushHeaderLen(value_bytes) + value_bytes - 1;
}

/// R-095 — resolve delta/exact on every `verify_code_part_len` instruction.
///
/// A constructor slot exists only where a property is actually LOADED, and a
/// method is lowered before the methods after it, so no single method knows
/// the contract's full placeholder set. This runs once the whole program is
/// lowered and counts the placeholders that were really emitted —
/// over-counting would inflate the pin and make every honest spend
/// unspendable. `lower` only ever appends PUBLIC methods, so the constructor's
/// placeholders (which the emitter never writes) are already excluded.
fn pinCodePartLength(methods: []types.StackMethod, properties: []const types.ANFProperty) void {
    var pin_count: usize = 0;
    var delta: i64 = 0;
    var exact = true;

    for (methods) |m| {
        for (m.instructions) |inst| {
            switch (inst) {
                .verify_code_part_len => pin_count += 1,
                .placeholder => |ph| {
                    // Matches the paramIndex space lowerLoadProp assigns.
                    var ctor_index: u32 = 0;
                    var type_name: ?[]const u8 = null;
                    for (properties) |prop| {
                        if (prop.initial_value != null) continue;
                        if (ctor_index == ph.param_index) {
                            type_name = prop.type_name;
                            break;
                        }
                        ctor_index += 1;
                    }
                    if (type_name) |t| {
                        if (constructorSlotGrowth(t)) |growth| {
                            delta += growth;
                        } else {
                            // No compile-time width. Growth is never negative,
                            // so the running sum is only a lower bound; the
                            // emitter records the field in `codePartLenSlots`
                            // and the SDK writes the deployed length (N-051).
                            exact = false;
                        }
                    } else {
                        exact = false;
                    }
                },
                else => {},
            }
        }
    }
    if (pin_count == 0) return;

    for (methods) |m| {
        for (m.instructions) |*inst| {
            if (inst.* == .verify_code_part_len) {
                inst.* = .{ .verify_code_part_len = .{ .delta = delta, .exact = exact } };
            }
        }
    }
}

fn setupMethodStack(ctx: *LowerCtx, program: types.ANFProgram, method: types.ANFMethod) !void {
    const bindings = methodBindings(method);

    if (methodUsesCodePartFull(bindings, program.properties, program.methods)) {
        try ctx.stack.push(ctx.allocator, "_codePart");
        ctx.trackDepth();
    }

    // BUG-100 fix: the OP_PUSH_TX signature is now derived on-chain from the
    // preimage (see lowerCheckPreimage), so NO _opPushTxSig witness item is
    // pushed. The unlocking script provides only the preimage.

    for (method.params) |param| {
        try ctx.stack.push(ctx.allocator, param.name);
    }
    ctx.trackDepth();

    // Issue #130: a method param whose name collides with a MUTABLE property
    // gets a duplicate stackMap slot once deserialize_state pushes that property
    // under the same name. Name lookups resolve to the shallowest match (the
    // deserialized property), so lowerLoadParam would read the stale on-chain
    // state instead of the witness value. Rename the colliding param's slot to a
    // reserved, collision-proof name up front and remember the mapping so
    // lowerLoadParam targets the real param slot. Only mutable properties are
    // deserialized onto the stack, so readonly shadows (handled purely by ANF
    // resolution) never enter this map, and non-colliding contracts get an empty
    // map — byte-identical output.
    for (method.params) |param| {
        const is_mutable_prop = for (program.properties) |prop| {
            if (!prop.readonly and std.mem.eql(u8, prop.name, param.name)) break true;
        } else false;
        if (is_mutable_prop) {
            if (ctx.stack.findDepth(param.name)) |d| {
                const renamed = try std.fmt.allocPrint(ctx.allocator, "__param_{s}", .{param.name});
                try ctx.owned_push_data.append(ctx.allocator, renamed);
                try ctx.stack.renameAtDepth(ctx.allocator, d, renamed);
                try ctx.renamed_params.put(ctx.allocator, param.name, renamed);
            }
        }
    }
}

// R-295: `setupPropertyStack` used to live here. Its entire body was
// `_ = ctx; _ = program;` — it took two parameters, discarded both, and had no
// callers.

/// W3: a parameter's declared type is `boolean`. The `--source` path fills
/// `type_info` from the surface parser; the `--ir` path (`ir/json.zig`
/// `parseParams`) only carries the textual `type`, so both spellings count.
fn paramIsBoolean(param: types.ANFParam) bool {
    return param.type_info == .boolean or std.mem.eql(u8, param.type_name, "boolean");
}

// ============================================================================
// #180 / #213 / D13: which public-method parameters get a width gate
// ============================================================================

/// Built-ins that consume a PubKey's bytes without copying them anywhere: a
/// signature check, or a fixed-width digest.
const pubkey_verify_funcs = [_][]const u8{ "checkSig", "checkMultiSig", "hash160" };

/// Every binding reachable from `bs`, nested `if` arms and loop bodies
/// included (pre-order: the binding, then its then-arm, else-arm or body).
fn flattenBindings(
    allocator: Allocator,
    bs: []const types.ANFBinding,
    out: *std.ArrayListUnmanaged(types.ANFBinding),
) Allocator.Error!void {
    for (bs) |b| {
        try out.append(allocator, b);
        switch (b.value) {
            .@"if" => |ie| {
                try flattenBindings(allocator, ie.then, out);
                try flattenBindings(allocator, ie.@"else", out);
            },
            .loop => |lp| try flattenBindings(allocator, lp.body, out),
            else => {},
        }
    }
}

/// Marks an output of an `asm()` span that an inlined helper left on the stack.
const span_output_suffix = "#@asm";

const arm_output_message = "stack lowering: an asm() span in an arm of an `if` leaves an output below a later value of that arm. " ++
    "A conditional leaves at most one value, so the output would be dropped and a later " ++
    "asm() span would pop the wrong operands. Let the arm end with the span, and give it one output.";

fn nameLessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn sameSlotName(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

fn sliceHasName(names: []const []const u8, name: []const u8) bool {
    for (names) |n| {
        if (std.mem.eql(u8, n, name)) return true;
    }
    return false;
}

/// `directRefs(v).includes(name)` of the TS reference: does `v` read the temp
/// `name` DIRECTLY? Nested arms are visited as their own bindings by
/// `flattenBindings`, so unlike `scanValueForRefs` this does not descend into
/// `if` / `loop` bodies and does not count `load_param`. The switch is
/// exhaustive: a new ANF kind must be added here, in all seven tiers and in
/// the Lean model (`directRefs`).
fn directRefsContain(v: types.ANFValue, name: []const u8) bool {
    const eql = std.mem.eql;
    return switch (v) {
        .load_const => |lc| switch (lc.value) {
            .string => |s| std.mem.startsWith(u8, s, "@ref:") and eql(u8, s[5..], name),
            else => false,
        },
        .bin_op => |bop| eql(u8, bop.left, name) or eql(u8, bop.right, name),
        .unary_op => |uop| eql(u8, uop.operand, name),
        .call => |c| sliceHasName(c.args, name),
        .method_call => |mc| eql(u8, mc.object, name) or sliceHasName(mc.args, name),
        .@"if" => |ie| eql(u8, ie.cond, name),
        .assert => |a| eql(u8, a.value, name),
        .update_prop => |up| eql(u8, up.value, name),
        .check_preimage => |cp| eql(u8, cp.preimage, name),
        .deserialize_state => |ds| eql(u8, ds.preimage, name),
        // `state_refs` is this tier's in-memory companion of `state_values`
        // (read by `scanValueForRefs` too); empty for source-built ANF.
        .add_output => |ao| eql(u8, ao.satoshis, name) or sliceHasName(ao.state_values, name) or
            sliceHasName(ao.state_refs, name) or eql(u8, ao.preimage, name),
        .add_raw_output => |aro| eql(u8, aro.satoshis, name) or eql(u8, aro.script_bytes, name),
        .add_data_output => |ado| eql(u8, ado.satoshis, name) or eql(u8, ado.script_bytes, name),
        .array_literal => |al| sliceHasName(al.elements, name),
        .load_param, .load_prop, .get_state_script, .loop, .raw_script => false,
    };
}

/// The names of the bindings whose value flows OUT of a body without being
/// referenced: the last binding of the method body (a private helper's return
/// value) and of every nested `if` arm and loop body (an arm's value, e.g. a
/// ternary). Such a temp has no direct reference to inspect, so it counts as
/// an "other use" (fail closed).
fn collectValueTails(
    allocator: Allocator,
    bs: []const types.ANFBinding,
    out: *std.StringHashMapUnmanaged(void),
) Allocator.Error!void {
    if (bs.len > 0) try out.put(allocator, bs[bs.len - 1].name, {});
    for (bs) |b| {
        switch (b.value) {
            .@"if" => |ie| {
                try collectValueTails(allocator, ie.then, out);
                try collectValueTails(allocator, ie.@"else", out);
            },
            .loop => |lp| try collectValueTails(allocator, lp.body, out),
            else => {},
        }
    }
}

/// D13: does the temp `name` (defined in a method whose flattened body is
/// `body`) only ever reach `pubkey_verify_funcs` — directly, through an
/// `@ref:` alias, an array literal, or a private helper's parameter? Any
/// other use (cat, comparison, output, state write, another built-in, ...)
/// answers false, and so does a temp in `tails` (it leaves its body as an
/// arm's or a helper's value; see `collectValueTails`). A name already on
/// `on_path` (branch merges re-bind locals by name) is a cycle and answers
/// false, as the Lean model's fuel-bounded walk does.
fn onlyVerifiedTemp(
    allocator: Allocator,
    name: []const u8,
    body: []const types.ANFBinding,
    tails: *const std.StringHashMapUnmanaged(void),
    methods: []const types.ANFMethod,
    on_path: *std.StringHashMapUnmanaged(void),
) Allocator.Error!bool {
    if (tails.contains(name)) return false;
    if (on_path.contains(name)) return false;
    try on_path.put(allocator, name, {});
    defer _ = on_path.remove(name);
    for (body) |b| {
        if (!directRefsContain(b.value, name)) continue;
        switch (b.value) {
            .call => |c| {
                if (!sliceHasName(&pubkey_verify_funcs, c.func)) return false;
            },
            .load_const, .array_literal => {
                if (!try onlyVerifiedTemp(allocator, b.name, body, tails, methods, on_path)) return false;
            },
            .method_call => |mc| {
                if (std.mem.eql(u8, mc.object, name)) return false;
                const pm = findPrivateMethod(methods, mc.method) orelse return false;
                for (mc.args, 0..) |arg, i| {
                    if (!std.mem.eql(u8, arg, name)) continue;
                    if (i >= pm.params.len) return false;
                    if (!try onlyVerifiedParam(allocator, pm.params[i].name, pm, methods)) return false;
                }
            },
            else => return false,
        }
    }
    return true;
}

/// Every `load_param pname` in `m`'s body satisfies `onlyVerifiedTemp`.
fn onlyVerifiedParam(
    allocator: Allocator,
    pname: []const u8,
    m: types.ANFMethod,
    methods: []const types.ANFMethod,
) Allocator.Error!bool {
    var flat = std.ArrayListUnmanaged(types.ANFBinding).empty;
    defer flat.deinit(allocator);
    try flattenBindings(allocator, methodBindings(m), &flat);
    var tails: std.StringHashMapUnmanaged(void) = .empty;
    defer tails.deinit(allocator);
    try collectValueTails(allocator, methodBindings(m), &tails);
    var on_path: std.StringHashMapUnmanaged(void) = .empty;
    defer on_path.deinit(allocator);
    for (flat.items) |b| {
        switch (b.value) {
            .load_param => |lp| {
                if (std.mem.eql(u8, lp.name, pname) and
                    !try onlyVerifiedTemp(allocator, b.name, flat.items, &tails, methods, &on_path)) return false;
            },
            else => {},
        }
    }
    return true;
}

/// A parameter's resolved type. `--ir` input carries only `type_name`
/// (ir/json.zig leaves `type_info` at `.unknown`), so fall back to parsing it.
fn paramRunarType(param: types.ANFParam) types.RunarType {
    return if (param.type_info != .unknown) param.type_info else types.parseRunarType(param.type_name);
}

/// #180 / #213 / D13 — THE rule (spec/type-system.md, "Fixed-width
/// parameters"): a public method's parameter is width-gated at entry iff its
/// type is fixed-width (`fixedWidthStateBytes`), except a `PubKey` whose value
/// only ever reaches checkSig / checkMultiSig / hash160. That exemption keeps
/// a plain P2PKH on its standard template; OP_CHECKSIG and the 20-byte digest
/// consume such a key without copying its bytes anywhere. A raw_script (asm)
/// takes its operands by stack position, so one with inputs that the method
/// reaches ends the exemption for all its keys (F-0408). `Sig` is never
/// gated (variable-width DER). Mirrored by `paramWidthGate?` in
/// runar-verification/RunarVerification/Pipeline.lean and by the TS reference
/// (`paramNeedsWidthGate` in 05-stack-lower.ts).
fn paramNeedsWidthGate(
    allocator: Allocator,
    param: types.ANFParam,
    method: types.ANFMethod,
    methods: []const types.ANFMethod,
) Allocator.Error!bool {
    const t = paramRunarType(param);
    if (LowerCtx.fixedWidthStateBytes(t) == 0) return false;
    if (t == .pub_key) {
        return !try onlyVerifiedParam(allocator, param.name, method, methods) or
            try reachesRawScriptInput(allocator, method, methods);
    }
    return true;
}

/// Does `m`, or a private method it reaches through calls, hold a raw_script
/// that takes a stack operand?
fn reachesRawScriptInput(
    allocator: Allocator,
    m: types.ANFMethod,
    methods: []const types.ANFMethod,
) Allocator.Error!bool {
    // Grows while it is read: a reached helper's bindings join the end.
    var reached = std.ArrayListUnmanaged(types.ANFBinding).empty;
    defer reached.deinit(allocator);
    try flattenBindings(allocator, methodBindings(m), &reached);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    var i: usize = 0;
    while (i < reached.items.len) : (i += 1) {
        switch (reached.items[i].value) {
            .raw_script => |rs| if (rs.in_arity > 0) return true,
            .method_call => |mc| {
                const callee = findPrivateMethod(methods, mc.method) orelse continue;
                if ((try seen.getOrPut(allocator, callee.name)).found_existing) continue;
                try flattenBindings(allocator, methodBindings(callee), &reached);
            },
            else => {},
        }
    }
    return false;
}

/// F-0408: the first use of a PubKey parameter that `paramNeedsWidthGate` does
/// not see.
///
/// The gate follows `load_param` bindings, which is how every frontend reads a
/// parameter. `--ir` input can also name the parameter's slot directly, or read
/// it through a name some method on the way gave it (an inlined helper's
/// undeclared `load_param` finds whatever slot carries that name). This walk
/// follows the key by name through every method it reaches and ignores order and
/// rebinding, so it can see too many uses, never too few. Every allocation is
/// the caller's arena's.
///
/// A key named like a mutable property waits under `__param_<name>` (issue
/// #130), so there the name itself means the state slot, not the key.
const KeyWalk = struct {
    const Names = std.StringHashMapUnmanaged(void);
    const Holder = struct { m: types.ANFMethod, names: Names };
    const Use = struct { method: []const u8, binding: []const u8 };

    arena: Allocator,
    methods: []const types.ANFMethod,
    properties: []const types.ANFProperty,
    key: []const u8,
    /// The methods the key may be live in, each with the names that may hold it.
    reached: std.ArrayListUnmanaged(Holder) = .empty,
    /// Those names over all methods: what an undeclared read may find.
    anywhere: Names = .empty,
    returning: Names = .empty,
    changed: bool = true,

    fn add(self: *KeyWalk, names: *Names, name: []const u8) Allocator.Error!void {
        const entry = try names.getOrPut(self.arena, name);
        if (!entry.found_existing) self.changed = true;
    }

    fn holds(self: *const KeyWalk, at: usize, name: []const u8) bool {
        return self.reached.items[at].names.contains(name);
    }

    /// The index in `reached` of `m` (method names are unique, D15).
    fn reach(self: *KeyWalk, m: types.ANFMethod) Allocator.Error!usize {
        for (self.reached.items, 0..) |h, i| {
            if (std.mem.eql(u8, h.m.name, m.name)) return i;
        }
        try self.reached.append(self.arena, .{ .m = m, .names = .empty });
        self.changed = true;
        return self.reached.items.len - 1;
    }

    /// Does the last binding of `bs`, its value, hold the key?
    fn tailHolds(self: *const KeyWalk, at: usize, bs: []const types.ANFBinding) Allocator.Error!bool {
        return bs.len > 0 and try self.refHolds(at, bs[bs.len - 1].name);
    }

    /// Does an operand of `v` yield the key? Reads the operands `directRefsContain` does.
    fn refsHold(self: *const KeyWalk, at: usize, v: types.ANFValue) Allocator.Error!bool {
        return switch (v) {
            .load_const => |lc| switch (lc.value) {
                .string => |s| std.mem.startsWith(u8, s, "@ref:") and try self.refHolds(at, s[5..]),
                else => false,
            },
            .bin_op => |bop| self.anyHolds(at, &.{ bop.left, bop.right }),
            .unary_op => |uop| self.refHolds(at, uop.operand),
            .call => |c| self.anyHolds(at, c.args),
            .method_call => |mc| try self.refHolds(at, mc.object) or try self.anyHolds(at, mc.args),
            .@"if" => |ie| self.refHolds(at, ie.cond),
            .assert => |a| self.refHolds(at, a.value),
            .update_prop => |up| self.refHolds(at, up.value),
            .check_preimage => |cp| self.refHolds(at, cp.preimage),
            .deserialize_state => |ds| self.refHolds(at, ds.preimage),
            .add_output => |ao| try self.anyHolds(at, &.{ ao.satoshis, ao.preimage }) or
                try self.anyHolds(at, ao.state_values) or try self.anyHolds(at, ao.state_refs),
            .add_raw_output => |aro| self.anyHolds(at, &.{ aro.satoshis, aro.script_bytes }),
            .add_data_output => |ado| self.anyHolds(at, &.{ ado.satoshis, ado.script_bytes }),
            .array_literal => |al| self.anyHolds(at, al.elements),
            .load_param, .load_prop, .get_state_script, .loop, .raw_script => false,
        };
    }

    fn anyHolds(self: *const KeyWalk, at: usize, refs: []const []const u8) Allocator.Error!bool {
        for (refs) |r| {
            if (try self.refHolds(at, r)) return true;
        }
        return false;
    }

    /// Does the operand `ref` in method `at` yield the key?
    fn refHolds(self: *const KeyWalk, at: usize, ref: []const u8) Allocator.Error!bool {
        if (self.holds(at, ref)) return true;
        if (!self.outerHolds(ref)) return false;
        if (std.mem.indexOfScalar(u8, ref, '#') != null) return true;
        var seen: Names = .empty;
        return !try self.leavesSlot(ref, self.reached.items[at].m, &seen);
    }

    /// May a slot some other method named `name`, or a hidden one (`__param_k`,
    /// `k#@1`), hold the key?
    fn outerHolds(self: *const KeyWalk, name: []const u8) bool {
        var slot = name[0 .. std.mem.indexOfScalar(u8, name, '#') orelse name.len];
        if (std.mem.startsWith(u8, slot, "__param_")) slot = slot["__param_".len..];
        return std.mem.eql(u8, slot, self.key) or self.anywhere.contains(slot) or self.anywhere.contains(name);
    }

    /// Does every binding of `name` in `m` leave a stack slot of that name? One
    /// that leaves none (an assert, an array literal, a call of a helper without
    /// a result) still satisfies the IR scope rule, and an operand naming it
    /// then finds an outer slot. A name no binding of `m` has is a parameter or
    /// a loop iterator, which has a slot. `seen` holds the names already being
    /// checked.
    fn leavesSlot(self: *const KeyWalk, name: []const u8, m: types.ANFMethod, seen: *Names) Allocator.Error!bool {
        const id = try std.fmt.allocPrint(self.arena, "{s}\n{s}", .{ m.name, name });
        if ((try seen.getOrPut(self.arena, id)).found_existing) return true;
        var flat: std.ArrayListUnmanaged(types.ANFBinding) = .empty;
        try flattenBindings(self.arena, methodBindings(m), &flat);
        for (flat.items) |b| {
            if (!std.mem.eql(u8, b.name, name)) continue;
            const leaves = switch (b.value) {
                .load_const => |lc| switch (lc.value) {
                    .string => |s| !std.mem.startsWith(u8, s, "@ref:") or try self.leavesSlot(s[5..], m, seen),
                    else => true,
                },
                .call => |c| !sliceHasName(&.{ "assert", "exit", "super" }, c.func),
                .@"if" => |ie| ie.results.len == 0 and try self.tailLeavesSlot(ie.then, m, seen) and
                    try self.tailLeavesSlot(ie.@"else", m, seen),
                .method_call => |mc| blk: {
                    const callee = findPrivateMethod(self.methods, mc.method) orelse break :blk false;
                    break :blk try self.tailLeavesSlot(methodBindings(callee), callee, seen);
                },
                .raw_script => |rs| rs.out_arity == 1,
                .assert, .update_prop, .deserialize_state, .array_literal, .loop => false,
                else => true,
            };
            if (!leaves) return false;
        }
        return true;
    }

    fn tailLeavesSlot(self: *const KeyWalk, bs: []const types.ANFBinding, m: types.ANFMethod, seen: *Names) Allocator.Error!bool {
        return bs.len > 0 and try self.leavesSlot(bs[bs.len - 1].name, m, seen);
    }

    fn property(self: *const KeyWalk, name: []const u8) ?types.ANFProperty {
        for (self.properties) |p| {
            if (std.mem.eql(u8, p.name, name)) return p;
        }
        return null;
    }

    /// Does a read of `name` in method `at` (0 is the key's own) yield the key?
    /// `prop` is the property a `load_prop` names, if it is declared.
    fn readHolds(self: *KeyWalk, at: usize, name: []const u8, prop: ?types.ANFProperty) Allocator.Error!bool {
        if (prop) |p| return !p.readonly and self.anywhere.contains(name);
        for (self.reached.items[at].m.params) |p| {
            if (std.mem.eql(u8, p.name, name)) {
                return self.holds(at, name) or (at == 0 and std.mem.eql(u8, name, self.key));
            }
        }
        if (self.outerHolds(name)) {
            try self.add(&self.reached.items[at].names, name);
        }
        return self.holds(at, name);
    }

    /// One pass over a block of method `at`; the first binding that uses the key.
    fn block(self: *KeyWalk, at: usize, bs: []const types.ANFBinding) Allocator.Error!?[]const u8 {
        for (bs) |b| {
            const held = switch (b.value) {
                .load_param => |lp| try self.readHolds(at, lp.name, null),
                .load_prop => |lp| try self.readHolds(at, lp.name, self.property(lp.name)),
                .get_state_script => blk: {
                    for (self.properties) |p| {
                        if (!p.readonly and self.anywhere.contains(p.name)) return b.name;
                    }
                    break :blk false;
                },
                .load_const, .array_literal => try self.refsHold(at, b.value),
                .method_call => |mc| blk: {
                    const callee = findPrivateMethod(self.methods, mc.method);
                    if (callee == null or self.holds(at, mc.object)) {
                        if (try self.refsHold(at, b.value)) return b.name;
                        break :blk false;
                    }
                    const to = try self.reach(callee.?);
                    for (mc.args, 0..) |arg, i| {
                        if (i >= callee.?.params.len) break;
                        if (!try self.refHolds(at, arg)) continue;
                        try self.add(&self.reached.items[to].names, callee.?.params[i].name);
                        try self.add(&self.anywhere, callee.?.params[i].name);
                    }
                    break :blk self.returning.contains(callee.?.name);
                },
                .call => |c| blk: {
                    if (!sliceHasName(&pubkey_verify_funcs, c.func) and try self.refsHold(at, b.value)) return b.name;
                    break :blk false;
                },
                .@"if" => |ie| blk: {
                    if (try self.refsHold(at, b.value)) return b.name;
                    if (try self.block(at, ie.then)) |used| return used;
                    if (try self.block(at, ie.@"else")) |used| return used;
                    break :blk try self.tailHolds(at, ie.then) or try self.tailHolds(at, ie.@"else");
                },
                .loop => |lp| blk: {
                    if (try self.block(at, lp.body)) |used| return used;
                    break :blk try self.tailHolds(at, lp.body);
                },
                else => blk: {
                    if (try self.refsHold(at, b.value)) return b.name;
                    break :blk false;
                },
            };
            if (held) {
                try self.add(&self.reached.items[at].names, b.name);
                try self.add(&self.anywhere, b.name);
            }
        }
        return null;
    }

    fn find(self: *KeyWalk, method: types.ANFMethod) Allocator.Error!?Use {
        const at_key = try self.reach(method);
        const renamed = if (self.property(self.key)) |p| !p.readonly else false;
        if (!renamed) {
            try self.add(&self.reached.items[at_key].names, self.key);
            try self.add(&self.anywhere, self.key);
        }
        while (self.changed) {
            self.changed = false;
            var at: usize = 0;
            while (at < self.reached.items.len) : (at += 1) {
                const m = self.reached.items[at].m;
                if (try self.block(at, methodBindings(m))) |used| return .{ .method = m.name, .binding = used };
                if (try self.tailHolds(at, methodBindings(m))) try self.add(&self.returning, m.name);
            }
        }
        return null;
    }
};

/// F-0408: refuse an `--ir` program whose script leaves out the width gate of a
/// PubKey parameter and still copies the parameter somewhere. Run on the ANF
/// that was lowered, where the gate was decided. The source path does not run
/// it: the frontends read a parameter's value through `load_param`. Shared
/// diagnostic, 7 tiers, left on the required_fields channel main.zig prints.
pub fn checkIrPubKeyWidthGates(
    allocator: Allocator,
    program: types.ANFProgram,
) error{ PubKeyWidthGateHidden, OutOfMemory }!void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    for (program.methods) |m| {
        if (!m.is_public or std.mem.eql(u8, m.name, "constructor")) continue;
        for (m.params) |p| {
            if (paramRunarType(p) != .pub_key) continue;
            if (try paramNeedsWidthGate(arena.allocator(), p, m, program.methods)) continue;
            var walk = KeyWalk{ .arena = arena.allocator(), .methods = program.methods, .properties = program.properties, .key = p.name };
            const use = try walk.find(m) orelse continue;
            required_fields.setDiag(
                "IR validation: method '{s}': PubKey parameter '{s}' is used by binding '{s}' of method '{s}' " ++
                    "outside checkSig / checkMultiSig / hash160, and is reached there by name, not through load_param of the parameter; " ++
                    "its width gate (#180/#213) would be left out",
                .{ m.name, p.name, use.binding, use.method },
            );
            return error.PubKeyWidthGateHidden;
        }
    }
}

pub fn methodBindings(method: types.ANFMethod) []const types.ANFBinding {
    return if (method.body.len > 0) method.body else method.bindings;
}

fn endsWithAssert(bindings: []const types.ANFBinding) bool {
    if (bindings.len == 0) return false;
    return switch (bindings[bindings.len - 1].value) {
        .assert => true,
        // TS reference compiler propagates `terminalAssert=true` into the
        // last `if` binding, and both branches leave a truthy value on the
        // stack instead of executing OP_VERIFY. Treat such a terminal `if`
        // as ending-with-assert.
        .@"if" => |ie| endsWithAssert(ie.then) and endsWithAssert(ie.@"else"),
        else => false,
    };
}

/// Returns true when the last binding is a `raw_script` with declared
/// out_arity 1. Mirrors the validator's `endsWithTerminalAsm` rule — such a
/// terminal asm({...}) leaves the single value that decides the spend.
fn endsWithTerminalRawScript(bindings: []const types.ANFBinding) bool {
    if (bindings.len == 0) return false;
    return switch (bindings[bindings.len - 1].value) {
        .raw_script => |rs| rs.out_arity == 1,
        .@"if" => |ie| (endsWithAssert(ie.then) or endsWithTerminalRawScript(ie.then)) and
            (endsWithAssert(ie.@"else") or endsWithTerminalRawScript(ie.@"else")),
        else => false,
    };
}

/// C27: the sole entry point used to hard-code `null` for the private-method
/// map, so the `method_call` recursion below was dead code — a `checkPreimage`
/// reachable ONLY through a private helper made this return false while the TS
/// reference (`methodUsesCheckPreimage(method.body, privateMethods)`,
/// 05-stack-lower.ts) returned true. Thread the real method list, using the
/// same `findPrivateMethod` lookup the inliner (`lowerMethodCall`) and the
/// sibling `methodReadsVarLenStateRec` use.
fn methodUsesCheckPreimage(
    bindings: []const types.ANFBinding,
    methods: []const types.ANFMethod,
) bool {
    return methodUsesCheckPreimageRec(bindings, methods, null);
}

/// F-0048: the private helpers on the current call path of a predicate walk,
/// as a parent-linked chain held on the native stack. A helper already on the
/// path is not entered again, which is all a call cycle needs; there is NO
/// depth cap. The cap that used to stand here (64 hops, answering "false")
/// made `methodReadsVarLenStateRec` report "reads no state" for a read 65 or
/// more helper hops deep, so Zig alone skipped `_codePart` and the
/// deserialization. Same rule as the per-descent `seen` map in Go's
/// `methodUsesCheckPreimageRec` / `methodReadsVarLenStateRec`.
const HelperPath = struct {
    name: []const u8,
    prev: ?*const HelperPath,

    fn contains(path: ?*const HelperPath, name: []const u8) bool {
        var cur = path;
        while (cur) |p| : (cur = p.prev) {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }
};

fn methodUsesCheckPreimageRec(
    bindings: []const types.ANFBinding,
    methods: []const types.ANFMethod,
    path: ?*const HelperPath,
) bool {
    for (bindings) |binding| {
        switch (binding.value) {
            .check_preimage => return true,
            .@"if" => |ie| {
                if (methodUsesCheckPreimageRec(ie.then, methods, path)) return true;
                if (methodUsesCheckPreimageRec(ie.@"else", methods, path)) return true;
            },
            .loop => |loop| {
                if (methodUsesCheckPreimageRec(loop.body, methods, path)) return true;
            },
            .method_call => |mc| {
                if (findPrivateMethod(methods, mc.method)) |target| {
                    if (!HelperPath.contains(path, target.name)) {
                        const next: HelperPath = .{ .name = target.name, .prev = path };
                        if (methodUsesCheckPreimageRec(methodBindings(target), methods, &next)) return true;
                    }
                }
            },
            else => {},
        }
    }
    return false;
}

/// N-055: the one diagnostic all seven tiers give an `--ir` program whose
/// `method_call` reaches a private method holding an output intrinsic.
/// F-0173: the shared sentence, without the IR gate's "method '<m>': " prefix.
pub const method_call_target_fmt = "method_call '{s}' does not name a private method of this contract; " ++
    "a builtin is a 'call', where the IR rules that guard it apply";

threadlocal var method_call_target_buf: [1024]u8 = undefined;
threadlocal var method_call_target_len: usize = 0;

fn setMethodCallTargetDiag(target: []const u8) void {
    const msg = std.fmt.bufPrint(&method_call_target_buf, method_call_target_fmt, .{target}) catch {
        method_call_target_len = 0;
        return;
    };
    method_call_target_len = msg.len;
}

/// The sentence recorded by the last `MethodCallTarget` refusal on this thread.
pub fn methodCallTargetDiag() []const u8 {
    if (method_call_target_len == 0) return "method_call does not name a private method of this contract";
    return method_call_target_buf[0..method_call_target_len];
}

/// F-0815: spec/stack-ir.md's static stack-depth limit, as in every peer tier.
pub const MAX_STACK_DEPTH: u32 = 800;

/// F-0815: the peers' sentence for a method over MAX_STACK_DEPTH.
pub const stack_depth_fmt = "method '{s}' exceeds maximum stack depth of 800 (actual: {d}). Simplify the contract logic";

threadlocal var stack_depth_buf: [1024]u8 = undefined;
threadlocal var stack_depth_len: usize = 0;

fn setStackDepthDiag(method_name: []const u8, actual: u32) void {
    const msg = std.fmt.bufPrint(&stack_depth_buf, stack_depth_fmt, .{ method_name, actual }) catch {
        stack_depth_len = 0;
        return;
    };
    stack_depth_len = msg.len;
}

/// The sentence recorded by the last `MaxStackDepthExceeded` refusal on this thread.
pub fn stackDepthDiag() []const u8 {
    if (stack_depth_len == 0) return "method exceeds maximum stack depth of 800";
    return stack_depth_buf[0..stack_depth_len];
}

pub const ir_output_delegation_error = "output intrinsics must be called from the public method or an inlined helper; --ir method_call delegation is not supported";

/// True if `bindings`, at any `if` / `loop` depth, hold an output intrinsic.
fn containsOutputIntrinsic(bindings: []const types.ANFBinding) bool {
    for (bindings) |binding| {
        switch (binding.value) {
            .add_output, .add_raw_output, .add_data_output => return true,
            .@"if" => |ie| {
                if (containsOutputIntrinsic(ie.then) or containsOutputIntrinsic(ie.@"else")) return true;
            },
            .loop => |loop| {
                if (containsOutputIntrinsic(loop.body)) return true;
            },
            else => {},
        }
    }
    return false;
}

fn methodUsesCodePart(bindings: []const types.ANFBinding) bool {
    for (bindings) |binding| {
        switch (binding.value) {
            .add_output, .add_raw_output, .add_data_output => return true,
            // R-287: `buildChangeOutput` / `buildStateOutput` used to be listed
            // here and in no other tier. Neither reads `_codePart` — the change
            // output is a plain P2PKH built from a pubkey hash and an amount —
            // and both only ever appear beside the `computeStateOutput` call
            // that already trips this predicate, so dropping them moves no
            // source-derived byte. On the `--ir` front door, where that
            // coupling does not hold, keeping them made Zig the odd tier out.
            .call => |call| {
                if (std.mem.eql(u8, call.func, "computeStateOutput") or
                    std.mem.eql(u8, call.func, "computeStateOutputHash"))
                {
                    return true;
                }
            },
            .@"if" => |ie| {
                if (methodUsesCodePart(ie.then) or methodUsesCodePart(ie.@"else")) return true;
            },
            .loop => |loop| {
                if (methodUsesCodePart(loop.body)) return true;
            },
            else => {},
        }
    }
    return false;
}

/// Whether a method reads a mutable state field whose `load_prop` can only be
/// answered from the `_codePart`-relative live-state path (issue #100).
///
/// The question is deliberately NOT "does this method read a var-length
/// property". It MUST agree with the branch `lowerDeserializeState` actually
/// takes, and that branch keys off a CONTRACT-level fact: `has_variable_length`
/// — does ANY mutable property carry a push-data length prefix. When one does,
/// the state section can only be located via the `_codePart`-relative offset, so
/// the WHOLE deserialization is gated on `_codePart`; without it the pass hits
/// its "no `_codePart`" shortcut, pushes NO mutable property, and every
/// `load_prop` falls through to the DEPLOY-TIME constructor placeholder instead
/// of the live on-chain value.
///
/// Two narrower versions of this question have already been wrong here:
///   R-015 (CL-BUG-138) asked the wrong TYPE question — "is it literally
///   `.byte_string`" rather than what `isVariableLengthStateType` says.
///   R-074 asked the wrong SCOPE question — "does THIS method read a var-length
///   property", when reading the fixed-size SIBLING of one is just as gated. A
///   terminal read of a `bigint` next to a `ByteString` authorised against the
///   deploy-time value forever.
/// So ask the deserializer's own question: if the contract has var-length state,
/// EVERY mutable-property read needs `_codePart`; otherwise none does, and
/// readonly-only reads plus the fixed-width path stay byte-unchanged.
///
/// C18: the read may live entirely inside a private helper reached via
/// `method_call`. `lowerMethodCall` INLINES private methods into the caller's
/// stack context, so that load_prop really does execute here — recurse through
/// private method bodies exactly like `methodUsesCheckPreimageRec` does (same
/// `findPrivateMethod` lookup the inliner uses, same `HelperPath` guard against
/// mutually recursive helpers, no depth cap). Without it a public method whose only
/// var-length state read sits behind a helper silently skips `_codePart` and
/// falls back to the deploy-time constant instead of the live on-chain state.
fn methodReadsVarLenState(
    bindings: []const types.ANFBinding,
    properties: []const types.ANFProperty,
    methods: []const types.ANFMethod,
) bool {
    var has_var_len = false;
    for (properties) |prop| {
        if (!prop.readonly and LowerCtx.isVariableLengthStateType(prop.type_info)) {
            has_var_len = true;
            break;
        }
    }
    if (!has_var_len) return false;
    return methodReadsVarLenStateRec(bindings, properties, methods, has_var_len, null);
}

fn methodReadsVarLenStateRec(
    bindings: []const types.ANFBinding,
    properties: []const types.ANFProperty,
    methods: []const types.ANFMethod,
    has_var_len: bool,
    path: ?*const HelperPath,
) bool {
    for (bindings) |binding| {
        switch (binding.value) {
            .load_prop => |lp| {
                for (properties) |prop| {
                    // `has_var_len` is the contract-level fact the deserializer
                    // itself branches on — see the doc comment above. A read of
                    // ANY mutable property is gated once it is true.
                    if (!prop.readonly and
                        has_var_len and
                        std.mem.eql(u8, prop.name, lp.name)) return true;
                }
            },
            // F-0048: getStateScript() reads every mutable property.
            .get_state_script => if (has_var_len) return true,
            .@"if" => |ie| {
                if (methodReadsVarLenStateRec(ie.then, properties, methods, has_var_len, path) or
                    methodReadsVarLenStateRec(ie.@"else", properties, methods, has_var_len, path)) return true;
            },
            .loop => |loop| {
                if (methodReadsVarLenStateRec(loop.body, properties, methods, has_var_len, path)) return true;
            },
            .method_call => |mc| {
                if (has_var_len and std.mem.eql(u8, mc.method, "getStateScript")) return true; // F-0048
                if (findPrivateMethod(methods, mc.method)) |target| {
                    if (!HelperPath.contains(path, target.name)) {
                        const next: HelperPath = .{ .name = target.name, .prev = path };
                        if (methodReadsVarLenStateRec(methodBindings(target), properties, methods, has_var_len, &next)) return true;
                    }
                }
            },
            else => {},
        }
    }
    return false;
}

/// Combined `_codePart` requirement (issue #100): continuation builders OR
/// terminal methods that read a mutable variable-length state field. Gated on
/// checkPreimage so the SDK side (which provisions _codePart) stays in sync.
pub fn methodUsesCodePartFull(
    bindings: []const types.ANFBinding,
    properties: []const types.ANFProperty,
    methods: []const types.ANFMethod,
) bool {
    return methodUsesCheckPreimage(bindings, methods) and
        (methodUsesCodePart(bindings) or methodReadsVarLenState(bindings, properties, methods));
}


const NameSet = std.StringHashMapUnmanaged(void);
const GssMap = std.AutoHashMapUnmanaged(*const types.ANFBinding, NameSet);

/// True for a `this.getStateScript()` binding, in either ANF spelling.
fn isGetStateScript(v: types.ANFValue) bool {
    return switch (v) {
        .get_state_script => true,
        .method_call => |mc| std.mem.eql(u8, mc.method, "getStateScript"),
        else => false,
    };
}

/// A `getStateScript()` at any if / loop depth (helpers not searched).
fn holdsGetStateScript(bindings: []const types.ANFBinding) bool {
    for (bindings) |b| {
        if (isGetStateScript(b.value)) return true;
        switch (b.value) {
            .@"if" => |ie| if (holdsGetStateScript(ie.then) or holdsGetStateScript(ie.@"else")) return true,
            .loop => |loop| if (holdsGetStateScript(loop.body)) return true,
            else => {},
        }
    }
    return false;
}

/// F-0048: add to `reads` every mutable property `bindings` read, at any
/// if / loop depth and through private helpers: a load_prop reads its
/// property, a getStateScript() reads every mutable property. Each helper is
/// walked once (`seen`), with no depth cap: a cap that stops early reports
/// "no read after", which consumes the slot -- the defect this guards.
fn stateReadsIn(
    allocator: std.mem.Allocator,
    bindings: []const types.ANFBinding,
    properties: []const types.ANFProperty,
    methods: []const types.ANFMethod,
    reads: *NameSet,
    seen: *NameSet,
) !void {
    for (bindings) |b| {
        if (isGetStateScript(b.value)) {
            for (properties) |prop| if (!prop.readonly) try reads.put(allocator, prop.name, {});
        }
        switch (b.value) {
            .load_prop => |lp| for (properties) |prop| {
                if (!prop.readonly and std.mem.eql(u8, prop.name, lp.name)) try reads.put(allocator, prop.name, {});
            },
            .@"if" => |ie| {
                try stateReadsIn(allocator, ie.then, properties, methods, reads, seen);
                try stateReadsIn(allocator, ie.@"else", properties, methods, reads, seen);
            },
            .loop => |loop| try stateReadsIn(allocator, loop.body, properties, methods, reads, seen),
            .method_call => |mc| if (findPrivateMethod(methods, mc.method)) |target| {
                if (!seen.contains(target.name)) {
                    try seen.put(allocator, target.name, {});
                    try stateReadsIn(allocator, methodBindings(target), properties, methods, reads, seen);
                }
            },
            else => {},
        }
    }
}

/// F-0048: which mutable-property slots each `getStateScript()` may CONSUME.
/// Recorded only for a call in the method body or an `if` arm of it (any
/// depth): there "later" is well defined, and a property no later binding
/// reads (`read_after` carries what the enclosing scopes read after the arm)
/// is consumed exactly as before. A call in a loop body runs again on the
/// next iteration and a call in a private helper can be inlined at several
/// sites, so those are not recorded and copy every slot; the leftover slots
/// are removed by the method's final cleanup.
fn recordConsumableStateProps(
    allocator: std.mem.Allocator,
    bindings: []const types.ANFBinding,
    read_after: *const NameSet,
    properties: []const types.ANFProperty,
    methods: []const types.ANFMethod,
    out: *GssMap,
) !void {
    var after = try read_after.clone(allocator);
    defer after.deinit(allocator);
    var i = bindings.len;
    while (i > 0) {
        i -= 1;
        const b = &bindings[i];
        if (isGetStateScript(b.value)) {
            var consumable: NameSet = .empty;
            errdefer consumable.deinit(allocator);
            for (properties) |prop| {
                if (!prop.readonly and !after.contains(prop.name)) try consumable.put(allocator, prop.name, {});
            }
            if (try out.fetchPut(allocator, b, consumable)) |old| {
                var prev = old.value;
                prev.deinit(allocator);
            }
        } else switch (b.value) {
            .@"if" => |ie| {
                try recordConsumableStateProps(allocator, ie.then, &after, properties, methods, out);
                try recordConsumableStateProps(allocator, ie.@"else", &after, properties, methods, out);
            },
            else => {},
        }
        var seen: NameSet = .empty;
        defer seen.deinit(allocator);
        try stateReadsIn(allocator, bindings[i .. i + 1], properties, methods, &after, &seen);
    }
}

/// The caller-scope stack slots a private method reads: every `load_param`
/// name that is not one of its own parameters and every `load_prop` name that
/// is not a contract property (`this.txPreimage` and `currentBlockHeight()` in
/// a helper lower to `load_prop txPreimage`, the CALLER's preimage slot),
/// including what the helpers it calls read, minus its own parameters (bound
/// by the call). Searched through if arms and loop bodies. Private methods are
/// inlined, so these are reads of the caller's slots at the call site;
/// `collectValueRefs` of a `method_call` is its arguments only, so without
/// `extendLastUsesForHelpers` the caller consumed its preimage before the
/// helper read it. N-264: an explicit work list over both the nesting and the
/// call graph; a call cycle (`--ir` only) contributes nothing. Mirrors
/// helperOuterReads in 05-stack-lower.ts. The result is owned by `memo`.
/// X-0004 / X-0005: every name an inlined private method can put a slot
/// under: its parameters, the bindings of its body (temporaries included,
/// through if arms and loop bodies) and its loops' iteration variables. Names
/// of the methods IT calls are not included: each of those calls is inlined,
/// and hidden from, on its own. The names are borrowed from the ANF.
fn inlinedHelperNames(
    allocator: Allocator,
    method: types.ANFMethod,
    out: *std.ArrayListUnmanaged([]const u8),
) Allocator.Error!void {
    var seen: NameSet = .empty;
    defer seen.deinit(allocator);
    for (method.params) |p| {
        if (!seen.contains(p.name)) {
            try seen.put(allocator, p.name, {});
            try out.append(allocator, p.name);
        }
    }
    var work: std.ArrayListUnmanaged([]const types.ANFBinding) = .empty;
    defer work.deinit(allocator);
    try work.append(allocator, method.body);
    while (work.pop()) |bs| {
        for (bs) |b| {
            if (!seen.contains(b.name)) {
                try seen.put(allocator, b.name, {});
                try out.append(allocator, b.name);
            }
            switch (b.value) {
                .@"if" => |ie| {
                    try work.append(allocator, ie.then);
                    try work.append(allocator, ie.@"else");
                },
                .loop => |lp| {
                    if (!seen.contains(lp.iter_var)) {
                        try seen.put(allocator, lp.iter_var, {});
                        try out.append(allocator, lp.iter_var);
                    }
                    try work.append(allocator, lp.body);
                },
                else => {},
            }
        }
    }
}

fn helperOuterReads(
    allocator: Allocator,
    program: types.ANFProgram,
    method: types.ANFMethod,
    memo: *std.StringHashMapUnmanaged(NameSet),
) Allocator.Error!*const NameSet {
    const Frame = struct {
        m: types.ANFMethod,
        expanded: bool = false,
        reads: NameSet = .empty,
        callees: std.ArrayListUnmanaged(types.ANFMethod) = .empty,
    };
    var stack: std.ArrayListUnmanaged(Frame) = .empty;
    defer {
        for (stack.items) |*f| {
            f.reads.deinit(allocator);
            f.callees.deinit(allocator);
        }
        stack.deinit(allocator);
    }
    var on_path: NameSet = .empty;
    defer on_path.deinit(allocator);
    // F-0165: each work item carries the iteration variables of the loops
    // enclosing that block of THIS method. A loop reads its iterator through
    // `load_param <iter_var>`, and that read resolves to the iterator's own
    // slot, never to a caller slot of the same name; counting it made the
    // caller protect its same-named slot across the call, so a helper local of
    // that name was left above it and answered the caller's later read. The
    // per-block name lists live in `iter_arena`.
    const Work = struct { bs: []const types.ANFBinding, iters: []const []const u8 };
    var work: std.ArrayListUnmanaged(Work) = .empty;
    defer work.deinit(allocator);
    var iter_arena = std.heap.ArenaAllocator.init(allocator);
    defer iter_arena.deinit();

    try stack.append(allocator, .{ .m = method });
    while (stack.items.len > 0) {
        const top = &stack.items[stack.items.len - 1];
        if (memo.contains(top.m.name)) {
            var f = stack.pop().?;
            f.reads.deinit(allocator);
            f.callees.deinit(allocator);
            continue;
        }
        if (!top.expanded) {
            top.expanded = true;
            work.clearRetainingCapacity();
            try work.append(allocator, .{ .bs = top.m.body, .iters = &.{} });
            while (work.pop()) |w| {
                for (w.bs) |b| {
                    switch (b.value) {
                        .load_param => |lp| {
                            var is_iter = false;
                            for (w.iters) |it| {
                                if (std.mem.eql(u8, it, lp.name)) is_iter = true;
                            }
                            if (!is_iter) try top.reads.put(allocator, lp.name, {});
                        },
                        .load_prop => |lp| {
                            var is_prop = false;
                            for (program.properties) |prop| {
                                if (std.mem.eql(u8, prop.name, lp.name)) is_prop = true;
                            }
                            if (!is_prop) try top.reads.put(allocator, lp.name, {});
                        },
                        .@"if" => |ie| {
                            try work.append(allocator, .{ .bs = ie.then, .iters = w.iters });
                            try work.append(allocator, .{ .bs = ie.@"else", .iters = w.iters });
                        },
                        .loop => |lp| {
                            const inner = try iter_arena.allocator().alloc([]const u8, w.iters.len + 1);
                            @memcpy(inner[0..w.iters.len], w.iters);
                            inner[w.iters.len] = lp.iter_var;
                            try work.append(allocator, .{ .bs = lp.body, .iters = inner });
                        },
                        .method_call => |mc| {
                            if (findPrivateMethod(program.methods, mc.method)) |callee| {
                                try top.callees.append(allocator, callee);
                            }
                        },
                        else => {},
                    }
                }
            }
            try on_path.put(allocator, top.m.name, {});
            // `top` may move when the stack grows: copy the callee list first.
            const callees = try allocator.dupe(types.ANFMethod, top.callees.items);
            defer allocator.free(callees);
            for (callees) |c| {
                if (!memo.contains(c.name) and !on_path.contains(c.name)) {
                    try stack.append(allocator, .{ .m = c });
                }
            }
            continue;
        }
        var f = stack.pop().?;
        defer f.callees.deinit(allocator);
        for (f.callees.items) |c| {
            if (memo.getPtr(c.name)) |r| {
                var it = r.iterator();
                while (it.next()) |e| try f.reads.put(allocator, e.key_ptr.*, {});
            }
        }
        for (f.m.params) |prm| _ = f.reads.remove(prm.name);
        try memo.put(allocator, f.m.name, f.reads);
        _ = on_path.remove(f.m.name);
    }
    if (memo.getPtr(method.name)) |r| return r;
    const empty_static = struct {
        const set: NameSet = .empty;
    };
    return &empty_static.set;
}

fn findPrivateMethod(methods: []const types.ANFMethod, name: []const u8) ?types.ANFMethod {
    for (methods) |method| {
        if (method.is_public or std.mem.eql(u8, method.name, "constructor")) continue;
        if (std.mem.eql(u8, method.name, name)) return method;
    }
    return null;
}

// R-295: an 88-line `emitDispatchTable` used to live here — a copy of the live
// method-lowering loop with no callers, which had already drifted away from it
// (it never gained the `endsWithTerminalRawScript` companion the live path
// uses). A second copy of the dispatch loop is the shape that absorbs a fix
// silently: the tests would all still pass.

// ============================================================================
// Tests
// ============================================================================

test "stack map basics" {
    const allocator = std.testing.allocator;
    var map = StackMap{};
    defer map.deinit(allocator);

    try map.push(allocator, "a");
    try map.push(allocator, "b");
    try map.push(allocator, "c");

    try std.testing.expectEqual(@as(?usize, 0), map.findDepth("c"));
    try std.testing.expectEqual(@as(?usize, 1), map.findDepth("b"));
    try std.testing.expectEqual(@as(?usize, 2), map.findDepth("a"));
    try std.testing.expectEqual(@as(?usize, null), map.findDepth("d"));
    try std.testing.expectEqual(@as(usize, 3), map.depth());
}

test "stack map push/pop" {
    const allocator = std.testing.allocator;
    var map = StackMap{};
    defer map.deinit(allocator);

    try map.push(allocator, "x");
    try map.push(allocator, "y");

    const popped = map.pop();
    try std.testing.expectEqualStrings("y", popped.?);
    try std.testing.expectEqual(@as(usize, 1), map.depth());
    try std.testing.expectEqual(@as(?usize, 0), map.findDepth("x"));
}

test "stack map clone" {
    const allocator = std.testing.allocator;
    var map = StackMap{};
    defer map.deinit(allocator);

    try map.push(allocator, "a");
    try map.push(allocator, "b");

    var cloned = try map.clone(allocator);
    defer cloned.deinit(allocator);

    try std.testing.expectEqual(@as(?usize, 0), cloned.findDepth("b"));
    try std.testing.expectEqual(@as(?usize, 1), cloned.findDepth("a"));

    _ = cloned.pop();
    try std.testing.expectEqual(@as(usize, 2), map.depth());
    try std.testing.expectEqual(@as(usize, 1), cloned.depth());
}

test "stack map removeAtDepth" {
    const allocator = std.testing.allocator;
    var map = StackMap{};
    defer map.deinit(allocator);

    try map.push(allocator, "a");
    try map.push(allocator, "b");
    try map.push(allocator, "c");

    try map.removeAtDepth(allocator, 1);
    try std.testing.expectEqual(@as(usize, 2), map.depth());
    try std.testing.expectEqual(@as(?usize, 0), map.findDepth("c"));
    try std.testing.expectEqual(@as(?usize, 1), map.findDepth("a"));
    try std.testing.expectEqual(@as(?usize, null), map.findDepth("b"));
}

test "stack map renameAtDepth" {
    const allocator = std.testing.allocator;
    var map = StackMap{};
    defer map.deinit(allocator);

    try map.push(allocator, "old");
    try map.renameAtDepth(allocator, 0, "new");
    try std.testing.expectEqual(@as(?usize, null), map.findDepth("old"));
    try std.testing.expectEqual(@as(?usize, 0), map.findDepth("new"));
}

test "stack map namedSlots" {
    const allocator = std.testing.allocator;
    var map = StackMap{};
    defer map.deinit(allocator);

    try map.push(allocator, "a");
    try map.push(allocator, null);
    try map.push(allocator, "b");

    var named = try map.namedSlots(allocator);
    defer named.deinit(allocator);

    try std.testing.expect(named.get("a") != null);
    try std.testing.expect(named.get("b") != null);
    try std.testing.expectEqual(@as(u32, 2), named.count());
}

test "bringToTop depth 0 no consume (DUP)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "x");
    try ctx.bringToTop("x", false);

    try std.testing.expectEqual(@as(usize, 1), ctx.instructions.items.len);
    try std.testing.expectEqual(Opcode.op_dup, ctx.instructions.items[0].op);
    try std.testing.expectEqual(@as(usize, 2), ctx.stack.depth());
    try std.testing.expectEqualStrings("x", ctx.stack.peekAtDepth(0).?);
    try std.testing.expectEqualStrings("x", ctx.stack.peekAtDepth(1).?);
}

test "bringToTop depth 0 consume (no-op)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "x");
    try ctx.bringToTop("x", true);

    try std.testing.expectEqual(@as(usize, 0), ctx.instructions.items.len);
    try std.testing.expectEqual(@as(usize, 1), ctx.stack.depth());
}

test "bringToTop depth 1 consume (SWAP)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "a");
    try ctx.stack.push(allocator, "b");
    try ctx.bringToTop("a", true);

    try std.testing.expectEqual(@as(usize, 1), ctx.instructions.items.len);
    try std.testing.expectEqual(Opcode.op_swap, ctx.instructions.items[0].op);
    try std.testing.expectEqualStrings("a", ctx.stack.peekAtDepth(0).?);
    try std.testing.expectEqualStrings("b", ctx.stack.peekAtDepth(1).?);
}

test "bringToTop depth 1 no consume (OVER)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "a");
    try ctx.stack.push(allocator, "b");
    try ctx.bringToTop("a", false);

    try std.testing.expectEqual(@as(usize, 1), ctx.instructions.items.len);
    try std.testing.expectEqual(Opcode.op_over, ctx.instructions.items[0].op);
    try std.testing.expectEqual(@as(usize, 3), ctx.stack.depth());
    try std.testing.expectEqualStrings("a", ctx.stack.peekAtDepth(0).?);
}

test "bringToTop depth 2 consume (ROT)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "a");
    try ctx.stack.push(allocator, "b");
    try ctx.stack.push(allocator, "c");
    try ctx.bringToTop("a", true);

    try std.testing.expectEqual(@as(usize, 1), ctx.instructions.items.len);
    try std.testing.expectEqual(Opcode.op_rot, ctx.instructions.items[0].op);
    try std.testing.expectEqual(@as(usize, 3), ctx.stack.depth());
    try std.testing.expectEqualStrings("a", ctx.stack.peekAtDepth(0).?);
}

test "bringToTop depth 3+ consume (ROLL)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "a");
    try ctx.stack.push(allocator, "b");
    try ctx.stack.push(allocator, "c");
    try ctx.stack.push(allocator, "d");
    try ctx.bringToTop("a", true);

    try std.testing.expectEqual(@as(usize, 2), ctx.instructions.items.len);
    try std.testing.expectEqual(@as(i64, 3), ctx.instructions.items[0].push_int);
    try std.testing.expectEqual(Opcode.op_roll, ctx.instructions.items[1].op);
    try std.testing.expectEqualStrings("a", ctx.stack.peekAtDepth(0).?);
    try std.testing.expectEqual(@as(usize, 4), ctx.stack.depth());
}

test "bringToTop depth 2+ no consume (PICK)" {
    const allocator = std.testing.allocator;
    var ctx = LowerCtx.init(allocator, test_program());
    defer ctx.deinit();

    try ctx.stack.push(allocator, "a");
    try ctx.stack.push(allocator, "b");
    try ctx.stack.push(allocator, "c");
    try ctx.bringToTop("a", false);

    try std.testing.expectEqual(@as(usize, 2), ctx.instructions.items.len);
    try std.testing.expectEqual(@as(i64, 2), ctx.instructions.items[0].push_int);
    try std.testing.expectEqual(Opcode.op_pick, ctx.instructions.items[1].op);
    try std.testing.expectEqual(@as(usize, 4), ctx.stack.depth());
    try std.testing.expectEqualStrings("a", ctx.stack.peekAtDepth(0).?);
}

test "lower simple P2PKH contract" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .call = .{
                .func = "checkSig",
                .args = &[_][]const u8{ "sig", "pubkey" },
            } },
        },
        .{
            .name = "t1",
            .value = .{ .assert = .{ .value = "t0" } },
        },
    };

    const ctor_params = [_]types.ParamNode{
        .{ .name = "pubKeyHash", .type_info = .ripemd160 },
    };

    const method = types.ANFMethod{
        .name = "unlock",
        .is_public = true,
        .params = @constCast(&[_]types.ANFParam{
            .{ .name = "sig", .type_name = "Sig" },
            .{ .name = "pubkey", .type_name = "PubKey" },
        }),
        .bindings = @constCast(&bindings),
    };

    var props = [_]types.ANFProperty{
        .{ .name = "pubKeyHash", .type_name = "Ripemd160", .readonly = true },
    };
    var methods_arr = [_]types.ANFMethod{method};
    const program = types.ANFProgram{
        .contract_name = "P2PKH",
        .properties = &props,
        .methods = &methods_arr,
        .constructor = .{ .params = @constCast(&ctor_params), .assertions = &.{} },
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    try std.testing.expectEqual(@as(usize, 1), result.methods.len);
    try std.testing.expectEqualStrings("unlock", result.methods[0].name);

    const insts = result.methods[0].instructions;
    try std.testing.expect(insts.len > 0);

    var found_checksig = false;
    var found_verify = false;
    for (insts) |inst| {
        switch (inst) {
            .op => |op| {
                if (op == .op_checksig) found_checksig = true;
                if (op == .op_verify) found_verify = true;
            },
            else => {},
        }
    }
    try std.testing.expect(found_checksig);
    try std.testing.expect(!found_verify);
}

/// The tail a public method body must have (F-0529), for tests whose subject is
/// what comes before it.
const assert_tail = [_]types.ANFBinding{
    .{ .name = "_ok", .value = .{ .load_const = .{ .value = .{ .boolean = true } } } },
    .{ .name = "_end", .value = .{ .assert = .{ .value = "_ok" } } },
};

// F-0529: `lower` appended OP_1 to a public method that does not end with an
// assert, so an empty body, or one that only computes, was spendable by anyone.
//
// Does NOT prove: that source or --ir reaches this check; both refuse such a
// method earlier (N-071).
test "lower refuses a public method that does not end with an assert (F-0529)" {
    const allocator = std.testing.allocator;
    const computes = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 42 } } } },
    };
    for ([_][]const types.ANFBinding{ &.{}, &computes }) |body| {
        const method = types.ANFMethod{ .name = "spend", .is_public = true, .params = &.{}, .bindings = @constCast(body) };
        const program = types.ANFProgram{
            .contract_name = "Open",
            .properties = &.{},
            .methods = @constCast(&[_]types.ANFMethod{method}),
        };
        try std.testing.expectError(error.PublicMethodMissingTerminalAssert, lower(allocator, program));
    }
}

// An --ir file can mark the constructor public. Lowered as a method, a
// constructor that ends with an assert became dispatch arm 0, spendable without
// a key. The script bytes are pinned for all tiers by
// conformance/negatives/f0529-public-constructor.json.
test "lower skips a constructor marked public" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const no_assert = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 42 } } } },
    };
    for ([_][]const types.ANFBinding{ &assert_tail, &no_assert }) |ctor_body| {
        const program = types.ANFProgram{
            .contract_name = "Marked",
            .properties = &.{},
            .methods = @constCast(&[_]types.ANFMethod{
                .{ .name = "constructor", .is_public = true, .params = &.{}, .bindings = @constCast(ctor_body) },
                .{ .name = "spend", .is_public = true, .params = &.{}, .bindings = @constCast(&assert_tail) },
            }),
        };
        const result = try lower(arena.allocator(), program);
        try std.testing.expectEqual(@as(usize, 1), result.methods.len);
        try std.testing.expectEqualStrings("spend", result.methods[0].name);
    }
}

test "lower arithmetic bindings" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .bin_op = .{
                .op = "+",
                .left = "x",
                .right = "y",
            } },
        },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "add",
        .is_public = true,
        .params = @constCast(&[_]types.ANFParam{
            .{ .name = "x", .type_name = "bigint" },
            .{ .name = "y", .type_name = "bigint" },
        }),
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Arithmetic",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    const insts = result.methods[0].instructions;
    var found_add = false;
    for (insts) |inst| {
        switch (inst) {
            .op => |op| {
                if (op == .op_add) found_add = true;
            },
            else => {},
        }
    }
    try std.testing.expect(found_add);
}

test "lower literal push" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 42 } } } },
        .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .boolean = true } } } },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "test_method",
        .is_public = true,
        .params = &.{},
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Literals",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    const insts = result.methods[0].instructions;
    try std.testing.expect(insts.len >= 2);
    try std.testing.expectEqual(@as(i64, 42), insts[0].push_int);
    try std.testing.expectEqual(true, insts[1].push_bool);
}

test "lower hash builtin" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .call = .{
                .func = "sha256",
                .args = &[_][]const u8{"data"},
            } },
        },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "hashIt",
        .is_public = true,
        .params = @constCast(&[_]types.ANFParam{
            .{ .name = "data", .type_name = "ByteString" },
        }),
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Hasher",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    var found_sha256 = false;
    for (result.methods[0].instructions) |inst| {
        switch (inst) {
            .op => |op| {
                if (op == .op_sha256) found_sha256 = true;
            },
            else => {},
        }
    }
    try std.testing.expect(found_sha256);
}

test "lower sha256Compress builtin" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .call = .{
                .func = "sha256Compress",
                .args = &[_][]const u8{ "state", "block" },
            } },
        },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "compress",
        .is_public = true,
        .params = @constCast(&[_]types.ANFParam{
            .{ .name = "state", .type_name = "ByteString" },
            .{ .name = "block", .type_name = "ByteString" },
        }),
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Sha256CompressTest",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    var found_lshift = false;
    var found_rshift = false;
    var found_bin2num = false;
    for (result.methods[0].instructions) |inst| {
        switch (inst) {
            .op => |op| {
                if (op == .op_lshift) found_lshift = true;
                if (op == .op_rshift) found_rshift = true;
                if (op == .op_bin2num) found_bin2num = true;
            },
            else => {},
        }
    }
    try std.testing.expect(found_lshift);
    try std.testing.expect(found_rshift);
    try std.testing.expect(found_bin2num);
}

test "lower sha256Finalize builtin" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .call = .{
                .func = "sha256Finalize",
                .args = &[_][]const u8{ "state", "remaining", "bit_len" },
            } },
        },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "finalize",
        .is_public = true,
        .params = @constCast(&[_]types.ANFParam{
            .{ .name = "state", .type_name = "ByteString" },
            .{ .name = "remaining", .type_name = "ByteString" },
            .{ .name = "bit_len", .type_name = "bigint" },
        }),
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Sha256FinalizeTest",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    var found_if = false;
    var found_else = false;
    var found_endif = false;
    var found_num2bin = false;
    for (result.methods[0].instructions) |inst| {
        switch (inst) {
            .op => |op| {
                if (op == .op_if) found_if = true;
                if (op == .op_else) found_else = true;
                if (op == .op_endif) found_endif = true;
                if (op == .op_num2bin) found_num2bin = true;
            },
            else => {},
        }
    }
    try std.testing.expect(found_if);
    try std.testing.expect(found_else);
    try std.testing.expect(found_endif);
    try std.testing.expect(found_num2bin);
}

test "lower if expression" {
    const allocator = std.testing.allocator;

    const then_bindings = [_]types.ANFBinding{
        .{ .name = "t_then", .value = .{ .load_const = .{ .value = .{ .integer = 1 } } } },
    };

    const else_bindings = [_]types.ANFBinding{
        .{ .name = "t_else", .value = .{ .load_const = .{ .value = .{ .integer = 0 } } } },
    };

    var if_expr = types.ANFIf{
        .cond = "cond",
        .then = @constCast(&then_bindings),
        .@"else" = @constCast(&else_bindings),
    };

    const bindings = [_]types.ANFBinding{
        .{ .name = "cond", .value = .{ .load_const = .{ .value = .{ .boolean = true } } } },
        .{ .name = "result", .value = .{ .@"if" = &if_expr } },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "choose",
        .is_public = true,
        .params = &.{},
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Chooser",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    var found_if = false;
    var found_else = false;
    var found_endif = false;
    for (result.methods[0].instructions) |inst| {
        switch (inst) {
            .op => |op| {
                if (op == .op_if) found_if = true;
                if (op == .op_else) found_else = true;
                if (op == .op_endif) found_endif = true;
            },
            else => {},
        }
    }
    try std.testing.expect(found_if);
    try std.testing.expect(found_else);
    try std.testing.expect(found_endif);
}

test "lower for loop unrolling" {
    const allocator = std.testing.allocator;

    const loop_body = [_]types.ANFBinding{
        .{ .name = "t_body", .value = .{ .load_const = .{ .value = .{ .integer = 99 } } } },
    };

    var loop_val = types.ANFLoop{
        .iter_var = "i",
        .count = 3,
        .body = @constCast(&loop_body),
    };

    const bindings = [_]types.ANFBinding{
        .{ .name = "loop_result", .value = .{ .loop = &loop_val } },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "looper",
        .is_public = true,
        .params = &.{},
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "Looper",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    var push_count: usize = 0;
    for (result.methods[0].instructions) |inst| {
        switch (inst) {
            .push_int => push_count += 1,
            else => {},
        }
    }
    // 3 iteration vars + 3 body constants = at least 6
    try std.testing.expect(push_count >= 6);
}

test "lower for loop keeps outer const alive across iterations (fix 5)" {
    // Regression: a const defined before the loop and referenced inside the
    // body (here via bin_op `base + i`) was consumed by the first iteration,
    // making iteration 2 fail with VariableNotFound. The deep outer-ref
    // collection now protects `base` across the non-final iterations.
    const allocator = std.testing.allocator;

    const loop_body = [_]types.ANFBinding{
        .{ .name = "t_sum", .value = .{ .bin_op = .{ .op = "+", .left = "base", .right = "i" } } },
    };

    var loop_val = types.ANFLoop{
        .iter_var = "i",
        .count = 3,
        .body = @constCast(&loop_body),
    };

    const bindings = [_]types.ANFBinding{
        .{ .name = "base", .value = .{ .load_const = .{ .value = .{ .integer = 5 } } } },
        .{ .name = "loop_result", .value = .{ .loop = &loop_val } },
    } ++ assert_tail;

    const method = types.ANFMethod{
        .name = "looper",
        .is_public = true,
        .params = &.{},
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "OuterRefLooper",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    // Previously threw VariableNotFound on the second iteration; must now
    // lower cleanly.
    const result = try lower(allocator, program);
    defer result.deinit(allocator);
    try std.testing.expect(result.methods.len == 1);
    try std.testing.expect(result.methods[0].instructions.len > 0);
}

test "lower rejects load_param of a missing param instead of emitting OP_0 (fix 5)" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    // Hand-written ANF referencing a parameter that is not on the stack.
    // The old fallback silently pushed OP_0 (producing scripts that passed
    // the interpreter but failed on chain); it must now hard-error.
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_param = .{ .name = "ghost" } } },
        .{ .name = "t1", .value = .{ .assert = .{ .value = "t0" } } },
    };

    const method = types.ANFMethod{
        .name = "spend",
        .is_public = true,
        .params = &.{},
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "GhostParam",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    try std.testing.expectError(LowerError.SilentOpZeroRefused, lower(allocator, program));
}

test "lower rejects load_prop for a property with no constructor slot (H1)" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    // #119 tail: a `load_prop` whose name is not a declared constructor-param
    // property used to be coerced onto slot 0, silently splicing an UNRELATED
    // constructor argument's placeholder into the locking script. It must now
    // hard-error instead. The contract has a real ctor-param property `pk`, and
    // the method reads a `ghost` property that is not declared at all.
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .load_prop = .{ .name = "ghost" } },
            .source_loc = .{ .file = "Ghost.runar.ts", .line = 7, .column = 4 },
        },
        .{ .name = "t1", .value = .{ .assert = .{ .value = "t0" } } },
    };

    var props = [_]types.ANFProperty{
        .{ .name = "pk", .type_name = "PubKey", .readonly = true },
    };
    var methods_arr = [_]types.ANFMethod{
        .{ .name = "spend", .is_public = true, .params = &.{}, .bindings = @constCast(&bindings) },
    };
    const program = types.ANFProgram{
        .contract_name = "Ghost",
        .properties = &props,
        .methods = &methods_arr,
    };

    try std.testing.expectError(LowerError.LoadPropNoConstructorSlot, lower(allocator, program));
}

test "lower accepts load_prop for a real constructor-param property (H1)" {
    // A genuine readonly constructor-param property has a deploy-time slot
    // (found == true) and must still lower to a placeholder without error.
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_prop = .{ .name = "pk" } } },
        .{ .name = "t1", .value = .{ .assert = .{ .value = "t0" } } },
    };

    var props = [_]types.ANFProperty{
        .{ .name = "pk", .type_name = "PubKey", .readonly = true },
    };
    var methods_arr = [_]types.ANFMethod{
        .{ .name = "spend", .is_public = true, .params = &.{}, .bindings = @constCast(&bindings) },
    };
    const ctor_params = [_]types.ParamNode{
        .{ .name = "pk", .type_info = .pub_key },
    };
    const program = types.ANFProgram{
        .contract_name = "Ok",
        .properties = &props,
        .methods = &methods_arr,
        .constructor = .{ .params = @constCast(&ctor_params), .assertions = &.{} },
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }
    try std.testing.expectEqual(@as(usize, 1), result.methods.len);
}

test "lower multi-method produces one StackMethod per public method" {
    const allocator = std.testing.allocator;

    const bindings1 = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 1 } } } },
    } ++ assert_tail;
    const bindings2 = [_]types.ANFBinding{
        .{ .name = "t0", .value = .{ .load_const = .{ .value = .{ .integer = 2 } } } },
    } ++ assert_tail;

    var methods_arr = [_]types.ANFMethod{
        .{ .name = "methodA", .is_public = true, .params = &.{}, .bindings = @constCast(&bindings1) },
        .{ .name = "methodB", .is_public = true, .params = &.{}, .bindings = @constCast(&bindings2) },
    };

    const program = types.ANFProgram{
        .contract_name = "MultiMethod",
        .properties = &.{},
        .methods = &methods_arr,
    };

    const result = try lower(allocator, program);
    defer {
        for (result.methods) |m| {
            allocator.free(m.instructions);
            if (m.instruction_source_locs.len > 0) allocator.free(m.instruction_source_locs);
        }
        allocator.free(result.methods);
    }

    // Dispatch wrapping is added at emit time, so stack_lower produces one
    // StackMethod per public method. The dispatch table opcodes (OP_DUP,
    // OP_NUMEQUAL, OP_IF, OP_ELSE, OP_ENDIF, OP_NUMEQUALVERIFY) live in emit.zig.
    try std.testing.expectEqual(@as(usize, 2), result.methods.len);
    try std.testing.expectEqualStrings("methodA", result.methods[0].name);
    try std.testing.expectEqualStrings("methodB", result.methods[1].name);
}

test "lower ecOnCurve preserves field prime pushdata" {
    const allocator = std.testing.allocator;

    const bindings = [_]types.ANFBinding{
        .{
            .name = "t0",
            .value = .{ .call = .{
                .func = "ecOnCurve",
                .args = @constCast(&[_][]const u8{"pt"}),
            } },
        },
        .{
            .name = "t1",
            .value = .{ .assert = .{ .value = "t0" } },
        },
    };

    const method = types.ANFMethod{
        .name = "check",
        .is_public = true,
        .params = @constCast(&[_]types.ANFParam{
            .{ .name = "pt", .type_name = "Point" },
        }),
        .bindings = @constCast(&bindings),
    };

    const program = types.ANFProgram{
        .contract_name = "ECTest",
        .properties = &.{},
        .methods = @constCast(&[_]types.ANFMethod{method}),
    };

    const result = try lower(allocator, program);
    defer result.deinit(allocator);

    var found = false;
    for (result.methods[0].instructions) |inst| {
        switch (inst) {
            .push_data => |data| {
                if (data.len != 33) continue;
                if (data[0] != 0x2f or data[1] != 0xfc or data[2] != 0xff or data[3] != 0xff or data[4] != 0xfe) continue;
                if (data[32] != 0x00) continue;
                found = true;
                break;
            },
            else => {},
        }
    }

    try std.testing.expect(found);
}

// ============================================================================
// Test helper
// ============================================================================

fn test_program() types.ANFProgram {
    return .{
        .contract_name = "_test_",
        .properties = &.{},
        .methods = &.{},
    };
}

/// Test-only shim exposing the private state-property size calculation.
/// Kept together with the in-file tests that exercise it; not part of any
/// public compiler API.
fn testStatePropSize(t: types.RunarType) !i64 {
    return LowerCtx.statePropSize(.{ .name = "p", .type_info = t, .readonly = false });
}

test "statePropSize P384Point is 96 bytes" {
    try std.testing.expectEqual(@as(i64, 96), try testStatePropSize(.p384_point));
}

test "statePropSize P256Point is 64 bytes" {
    try std.testing.expectEqual(@as(i64, 64), try testStatePropSize(.p256_point));
}

test "statePropSize covers all fixed-size state types" {
    try std.testing.expectEqual(@as(i64, 8), try testStatePropSize(.bigint));
    try std.testing.expectEqual(@as(i64, 1), try testStatePropSize(.boolean));
    try std.testing.expectEqual(@as(i64, 20), try testStatePropSize(.addr));
    try std.testing.expectEqual(@as(i64, 20), try testStatePropSize(.ripemd160));
    try std.testing.expectEqual(@as(i64, 32), try testStatePropSize(.sha256));
    try std.testing.expectEqual(@as(i64, 33), try testStatePropSize(.pub_key));
    try std.testing.expectEqual(@as(i64, 64), try testStatePropSize(.point));
    try std.testing.expectEqual(@as(i64, 8), try testStatePropSize(.rabin_sig));
    try std.testing.expectEqual(@as(i64, 8), try testStatePropSize(.rabin_pub_key));
}

test "statePropSize covers all variable-length state types" {
    try std.testing.expectEqual(@as(i64, -1), try testStatePropSize(.byte_string));
    try std.testing.expectEqual(@as(i64, -1), try testStatePropSize(.sig));
    try std.testing.expectEqual(@as(i64, -1), try testStatePropSize(.sig_hash_preimage));
}

// --- Integration: stateful contracts with uncommon state types compile ---

fn loweredGetStateScript(allocator: std.mem.Allocator, prop_type: types.RunarType, type_name: []const u8) !types.StackProgram {
    const bindings = try allocator.dupe(types.ANFBinding, &[_]types.ANFBinding{
        .{ .name = "_state", .value = .{ .get_state_script = {} } },
        .{ .name = "t0", .value = .{ .assert = .{ .value = "_state" } } },
    });

    const props = try allocator.dupe(types.ANFProperty, &[_]types.ANFProperty{
        .{ .name = "field", .type_name = type_name, .type_info = prop_type, .readonly = false },
    });

    const methods = try allocator.dupe(types.ANFMethod, &[_]types.ANFMethod{
        .{ .name = "snapshot", .is_public = true, .params = &.{}, .bindings = bindings },
    });

    const program = types.ANFProgram{
        .contract_name = "S",
        .parent_class = .stateful_smart_contract,
        .properties = props,
        .methods = methods,
        .constructor = .{ .params = &.{}, .assertions = &.{} },
    };
    defer allocator.free(bindings);
    defer allocator.free(props);
    defer allocator.free(methods);
    return try lower(allocator, program);
}

test "stateful contract with RabinSig state property compiles" {
    const allocator = std.testing.allocator;
    const result = try loweredGetStateScript(allocator, .rabin_sig, "RabinSig");
    defer result.deinit(allocator);
    try std.testing.expect(result.methods.len == 1);
    try std.testing.expect(result.methods[0].instructions.len > 0);
}

test "stateful contract with Sig state property compiles" {
    const allocator = std.testing.allocator;
    const result = try loweredGetStateScript(allocator, .sig, "Sig");
    defer result.deinit(allocator);
    try std.testing.expect(result.methods.len == 1);
    try std.testing.expect(result.methods[0].instructions.len > 0);
}

test "stateful contract with Ripemd160 state property compiles" {
    const allocator = std.testing.allocator;
    const result = try loweredGetStateScript(allocator, .ripemd160, "Ripemd160");
    defer result.deinit(allocator);
    try std.testing.expect(result.methods.len == 1);
    try std.testing.expect(result.methods[0].instructions.len > 0);
}

test "stateful contract with P384Point state property compiles" {
    const allocator = std.testing.allocator;
    const result = try loweredGetStateScript(allocator, .p384_point, "P384Point");
    defer result.deinit(allocator);
    try std.testing.expect(result.methods.len == 1);
    try std.testing.expect(result.methods[0].instructions.len > 0);
}
