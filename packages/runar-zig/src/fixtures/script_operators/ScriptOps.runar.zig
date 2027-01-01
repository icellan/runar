const std = @import("std");
const runar = @import("runar");

/// One native operator per branch. Zig code for script_operators_f0199_test.zig,
/// not a contract the Rúnar compiler accepts.
pub const ScriptOps = struct {
    pub const Contract = runar.StatefulSmartContract;

    count: i64 = 0,
    cells: [2]i64 = .{ 1, 1 },

    pub fn apply(op: []const u8, a: i64, b: i64) i64 {
        if (is(op, "add")) return a + b;
        if (is(op, "sub")) return a - b;
        if (is(op, "mul")) return a * b;
        if (is(op, "div")) return @divTrunc(a, b);
        if (is(op, "mod")) return @rem(a, b);
        if (is(op, "shl")) return a << b;
        if (is(op, "shr")) return a >> b;
        if (is(op, "and")) return a & b;
        if (is(op, "or")) return a | b;
        if (is(op, "xor")) return a ^ b;
        if (is(op, "eq")) return truth(a == b);
        if (is(op, "ne")) return truth(a != b);
        if (is(op, "lt")) return truth(a < b);
        if (is(op, "le")) return truth(a <= b);
        if (is(op, "gt")) return truth(a > b);
        if (is(op, "ge")) return truth(a >= b);
        if (is(op, "safediv")) return runar.safediv(a, b);
        if (is(op, "safemod")) return runar.safemod(a, b);
        if (is(op, "divmod")) return runar.divmod(a, b);
        unreachable;
    }

    pub fn applyUnary(op: []const u8, a: i64) i64 {
        if (is(op, "neg")) return -a;
        if (is(op, "not")) return ~a;
        if (is(op, "abs")) return runar.abs(a);
        unreachable;
    }

    pub fn atSize(a: i64, size: i64) []const u8 {
        const width: i32 = 8;
        return if (size == 8) runar.num2bin(a, @intCast(width)) else runar.num2bin(a, size);
    }

    pub fn packOf(a: i64) []const u8 {
        return runar.pack(a);
    }

    pub fn plusZero(a: i64) i64 {
        return a + 0;
    }

    pub fn floored(a: i64, b: i64) i64 {
        return @mod(a, b);
    }

    pub fn literals() i64 {
        return 5 & 256;
    }

    pub fn moreLiterals() [3]i64 {
        return .{ ~5, @divTrunc(-7, 2), 1 + 2 * 3 - 4 / 2 };
    }

    pub fn assigned(start: i64, n: i64) i64 {
        var a = start;
        a <<= n;
        a >>= n;
        a >>= n;
        a |= 256;
        var i: usize = 0;
        while (i < 2) : (i += 1) {
            a += 1;
        }
        a -= 1;
        return a;
    }

    pub fn cellAtRaw(self: *const ScriptOps) i64 {
        return self.cells[@intCast(self.count >> 1)];
    }

    pub fn halve(self: *ScriptOps) void {
        self.count >>= 1;
    }

    pub fn restore(self: *ScriptOps) void {
        self.count = self.count | 5;
    }

    pub fn orZero(self: *ScriptOps) void {
        self.count = self.count | 0;
    }

    pub fn both(self: *ScriptOps) void {
        self.count = (self.count >> 1) | 5;
    }

    pub fn outer(self: *ScriptOps) void {
        self.halve();
        self.count = self.count | 5;
    }

    pub fn halveCell(self: *ScriptOps) void {
        self.cells[0] >>= 1;
    }

    pub fn emit(self: *ScriptOps, ctx: anytype) void {
        ctx.addOutput(self.count >> 1, .{ self.count >> 1, true, "ab", self.cells, @as(i64, 7) });
    }

    pub fn average(self: *ScriptOps, b: i64) void {
        self.count = @divTrunc(self.count + b, 2);
    }

    pub fn double(self: *ScriptOps) void {
        self.count *= 2;
    }

    pub fn check(self: *const ScriptOps, expected: i64) void {
        runar.assert(self.count + 1 == expected and !(self.count != 1));
    }

    fn is(a: []const u8, b: []const u8) bool {
        return std.mem.eql(u8, a, b);
    }

    fn truth(b: bool) i64 {
        return if (b) 1 else 0;
    }
};
