//! How pass 4 must lower the array locals of one method body. Mirrors
//! `packages/runar-compiler/src/passes/array-locals.ts`.
//!
//! A local array (`const k = [a, b]`, only ever read by `checkMultiSig`) has no
//! slot of its own: stack lowering keeps the NAMES of its elements and resolves
//! them where the array is read. Two source shapes break that.
//!
//!   - The array is reassigned in one arm of an `if` and read after it. There is
//!     no slot the arms could merge, so the read saw the array from before. Such
//!     an array is `scalar`: pass 4 binds each element as an ordinary local and
//!     rebuilds the array at every read.
//!   - An element is a local that is reassigned before the array is read. The
//!     read saw the new value. The element is copied when the array is built
//!     (`snapshots`).
//!
//! Every other array keeps the lowering, and the bytes, it always had.
//!
//! Everything is allocated from pass 4's arena and never freed here.

const std = @import("std");
const types = @import("../ir/types.zig");

const Allocator = std.mem.Allocator;
const Expression = types.Expression;
const Statement = types.Statement;

pub const NameSet = std.StringHashMapUnmanaged(void);

pub const Plan = struct {
    /// Source names of the arrays lowered element by element.
    scalar: NameSet = .empty,
    /// Array name -> the locals copied when that array is built.
    snapshots: std.StringHashMapUnmanaged(NameSet) = .empty,
};

/// One enclosing block of an event: a loop, or an arm of an `if`.
const Block = struct {
    id: usize,
    kind: enum { loop, then, @"else" },

    fn eql(a: Block, b: Block) bool {
        return a.id == b.id and a.kind == b.kind;
    }
};

const Event = struct {
    name: []const u8,
    index: usize,
    path: []const Block,
    value: ?Expression = null,

    fn named(e: Event, name: []const u8) bool {
        return std.mem.eql(u8, e.name, name);
    }

    fn within(e: Event, block: Block) bool {
        for (e.path) |b| {
            if (b.eql(block)) return true;
        }
        return false;
    }
};

/// Whether `b` can run after `a`: later in the text, or in a later lap of a
/// shared loop.
fn mayFollow(a: Event, b: Event) bool {
    const shared = @min(a.path.len, b.path.len);
    for (a.path[0..shared], b.path[0..shared]) |pa, pb| {
        if (pa.eql(pb)) {
            if (pa.kind == .loop) return true;
            continue;
        }
        if (pa.id == pb.id) return false; // the two arms of one `if`
        break;
    }
    return b.index > a.index;
}

fn anyRead(reads: []const Event, name: []const u8, ctx: anytype, comptime pred: fn (@TypeOf(ctx), Event) bool) bool {
    for (reads) |r| {
        if (r.named(name) and pred(ctx, r)) return true;
    }
    return false;
}

/// Whether any local is bound to an array literal. Without one no local holds an
/// array, and the plan is empty.
pub fn bindsArrayLiteral(body: []const Statement) bool {
    for (body) |stmt| {
        const found = switch (stmt) {
            .const_decl => |d| holdsArrayLiteral(d.value),
            .let_decl => |d| if (d.value) |v| holdsArrayLiteral(v) else false,
            .assign => |a| holdsArrayLiteral(a.value),
            .if_stmt => |s| bindsArrayLiteral(s.then_body) or bindsArrayLiteral(s.else_body orelse &.{}),
            .for_stmt => |s| bindsArrayLiteral(s.body),
            .assert_stmt, .expr_stmt, .return_stmt => false,
        };
        if (found) return true;
    }
    return false;
}

fn holdsArrayLiteral(expr: Expression) bool {
    return switch (expr) {
        .array_literal => true,
        .ternary => |t| holdsArrayLiteral(t.then_expr) or holdsArrayLiteral(t.else_expr),
        else => false,
    };
}

/// `lower` supplies pass 4's own `collectReads` and `endsWithReturn`, so the
/// plan and the lowering agree on what is a read and which `if` absorbs the
/// statements after it.
pub fn Planner(comptime lower: type) type {
    return struct {
        const Self = @This();
        const Error = Allocator.Error;

        allocator: Allocator,
        decls: std.ArrayListUnmanaged(Event) = .empty,
        assigns: std.ArrayListUnmanaged(Event) = .empty,
        reads: std.ArrayListUnmanaged(Event) = .empty,
        next_index: usize = 0,
        next_block: usize = 0,

        /// Plan one body. Names are matched by their source spelling, so a
        /// shadowing declaration can only add an array to the plan, which costs
        /// bytes and never correctness.
        ///
        /// `bound_params` are the parameters pass 4 binds as locals (those an
        /// inlined helper reassigns). Any other parameter is read through a
        /// fresh copy.
        pub fn plan(allocator: Allocator, body: []const Statement, bound_params: []const []const u8) Error!Plan {
            var self = Self{ .allocator = allocator };
            try self.walk(body, &.{});
            return self.decide(bound_params);
        }

        fn add(self: *Self, list: *std.ArrayListUnmanaged(Event), name: []const u8, path: []const Block, value: ?Expression) Error!void {
            try list.append(self.allocator, .{ .name = name, .index = self.next_index, .path = path, .value = value });
            self.next_index += 1;
        }

        fn readsOf(self: *Self, expr: Expression, path: []const Block) Error!void {
            var names: NameSet = .empty;
            defer names.deinit(self.allocator);
            try lower.collectReads(self.allocator, expr, &names);
            var it = names.keyIterator();
            while (it.next()) |name| try self.add(&self.reads, name.*, path, null);
        }

        fn enter(self: *Self, path: []const Block, block: Block) Error![]const Block {
            return std.mem.concat(self.allocator, Block, &.{ path, &.{block} });
        }

        fn blockId(self: *Self) usize {
            self.next_block += 1;
            return self.next_block;
        }

        /// Record every read, declaration and assignment of a bare local, in
        /// source order.
        fn walk(self: *Self, stmts: []const Statement, path: []const Block) Error!void {
            for (stmts, 0..) |stmt, i| {
                switch (stmt) {
                    .const_decl => |d| {
                        try self.readsOf(d.value, path);
                        try self.add(&self.decls, d.name, path, d.value);
                    },
                    .let_decl => |d| {
                        if (d.value) |v| try self.readsOf(v, path);
                        try self.add(&self.decls, d.name, path, d.value);
                    },
                    .assign => |a| {
                        try self.readsOf(a.value, path);
                        if (a.index_target) |ia| {
                            try self.readsOf(ia.index, path);
                        } else if (!a.target_is_property) {
                            try self.add(&self.assigns, a.target, path, a.value);
                        }
                    },
                    .if_stmt => |s| {
                        try self.readsOf(s.condition, path);
                        const id = self.blockId();
                        try self.walk(s.then_body, try self.enter(path, .{ .id = id, .kind = .then }));
                        const else_path = try self.enter(path, .{ .id = id, .kind = .@"else" });
                        const else_body: []const Statement = s.else_body orelse &.{};
                        // `lowerStatementsWithReads` moves the statements after
                        // an early return into the else arm.
                        if (else_body.len == 0 and i + 1 < stmts.len and lower.endsWithReturn(s.then_body)) {
                            return self.walk(stmts[i + 1 ..], else_path);
                        }
                        try self.walk(else_body, else_path);
                    },
                    // The header holds no expression: this AST keeps its bounds
                    // as integers.
                    .for_stmt => |s| try self.walk(s.body, try self.enter(path, .{ .id = self.blockId(), .kind = .loop })),
                    .assert_stmt => |s| try self.readsOf(s.condition, path),
                    .expr_stmt => |s| try self.readsOf(s.expr, path),
                    .return_stmt => |s| if (s.value) |v| try self.readsOf(v, path),
                }
            }
        }

        /// The array values an expression can evaluate to, looking through `?:`.
        fn sources(self: *Self, expr: Expression, out: *std.ArrayListUnmanaged(Expression)) Error!void {
            switch (expr) {
                .ternary => |t| {
                    try self.sources(t.then_expr, out);
                    try self.sources(t.else_expr, out);
                },
                .array_literal, .identifier => try out.append(self.allocator, expr),
                else => {},
            }
        }

        fn declaredOutside(self: *const Self, name: []const u8, block: Block) bool {
            for (self.decls.items) |d| {
                if (d.named(name) and !d.within(block)) return true;
            }
            return false;
        }

        /// Whether the array assigned by `w` must be bound element by element.
        fn needsElements(self: *const Self, w: Event) bool {
            const value = w.value.?;
            // `k = c ? [..] : [..]` is an assignment in both arms of an `if`.
            if (value == .ternary) return true;
            // Assigned in an arm, read outside that arm (or by its next lap).
            var i = w.path.len;
            while (i > 0) {
                i -= 1;
                const arm = w.path[i];
                if (arm.kind == .loop) continue;
                const Ctx = struct { w: Event, arm: Block };
                if (self.declaredOutside(w.name, arm) and anyRead(self.reads.items, w.name, Ctx{ .w = w, .arm = arm }, struct {
                    fn escapes(c: Ctx, r: Event) bool {
                        return mayFollow(c.w, r) and (!r.within(c.arm) or r.index < c.w.index);
                    }
                }.escapes)) return true;
                break;
            }
            // Built in one lap, read in the next before it is built again: the
            // names of its elements already mean the new lap's values.
            if (value == .array_literal) {
                for (w.path) |b| {
                    if (b.kind != .loop or !self.declaredOutside(w.name, b)) continue;
                    const Ctx = struct { w: Event, loop: Block };
                    if (anyRead(self.reads.items, w.name, Ctx{ .w = w, .loop = b }, struct {
                        fn nextLap(c: Ctx, r: Event) bool {
                            return r.index < c.w.index and r.within(c.loop);
                        }
                    }.nextLap)) return true;
                }
            }
            return false;
        }

        /// Whether the local `name` is reassigned after the array built at `e`
        /// and one of the arrays `sharing` its elements is read after that.
        fn readAfterChange(self: *const Self, e: Event, name: []const u8, sharing: *const NameSet) bool {
            for (self.assigns.items) |w| {
                if (!w.named(name) or !mayFollow(e, w)) continue;
                for (self.reads.items) |r| {
                    if (sharing.contains(r.name) and mayFollow(w, r)) return true;
                }
            }
            return false;
        }

        fn decide(self: *Self, bound_params: []const []const u8) Error!Plan {
            const a = self.allocator;
            var result = Plan{};
            const Site = struct { event: Event, sources: []const Expression };
            var sites: std.ArrayListUnmanaged(Site) = .empty;
            for ([_][]const Event{ self.decls.items, self.assigns.items }) |events| {
                for (events) |e| {
                    var out: std.ArrayListUnmanaged(Expression) = .empty;
                    if (e.value) |v| try self.sources(v, &out);
                    try sites.append(a, .{ .event = e, .sources = out.items });
                }
            }

            // The locals that hold an array.
            var arrays: NameSet = .empty;
            var size: usize = std.math.maxInt(usize);
            while (size != arrays.count()) {
                size = arrays.count();
                for (sites.items) |s| {
                    for (s.sources) |v| {
                        if (v == .array_literal or arrays.contains(v.identifier)) try arrays.put(a, s.event.name, {});
                    }
                }
            }
            if (arrays.count() == 0) return result;

            for (self.assigns.items) |w| {
                if (arrays.contains(w.name) and self.needsElements(w)) try result.scalar.put(a, w.name, {});
            }
            // The elements of an alias `k = j` are only known if `j` is scalar
            // too.
            size = std.math.maxInt(usize);
            while (size != result.scalar.count()) {
                size = result.scalar.count();
                for (sites.items) |s| {
                    if (!result.scalar.contains(s.event.name)) continue;
                    for (s.sources) |v| {
                        if (v == .identifier and arrays.contains(v.identifier)) try result.scalar.put(a, v.identifier, {});
                    }
                }
            }

            var local_names: NameSet = .empty;
            for (self.decls.items) |d| try local_names.put(a, d.name, {});
            for (bound_params) |p| try local_names.put(a, p, {});
            for (sites.items) |s| {
                const e = s.event;
                if (!arrays.contains(e.name) or result.scalar.contains(e.name)) continue;
                // Every array that may share this one's elements.
                var sharing: NameSet = .empty;
                try sharing.put(a, e.name, {});
                size = 0;
                while (size != sharing.count()) {
                    size = sharing.count();
                    for (sites.items) |other| {
                        for (other.sources) |v| {
                            if (v == .identifier and sharing.contains(v.identifier)) try sharing.put(a, other.event.name, {});
                        }
                    }
                }
                for (s.sources) |v| {
                    const alias = [_]Expression{v};
                    const elements: []const Expression = switch (v) {
                        .array_literal => |elems| elems,
                        else => if (result.scalar.contains(v.identifier)) &alias else &.{},
                    };
                    for (elements) |x| {
                        if (x != .identifier or !local_names.contains(x.identifier)) continue;
                        if (!self.readAfterChange(e, x.identifier, &sharing)) continue;
                        const gop = try result.snapshots.getOrPut(a, e.name);
                        if (!gop.found_existing) gop.value_ptr.* = .empty;
                        try gop.value_ptr.put(a, x.identifier, {});
                    }
                }
            }
            return result;
        }
    };
}
