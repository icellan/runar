//! Script semantics for the operators in a contract's methods (F-0199).
//!
//! The compiler lowers `<< >> & | ^ ~` to opcodes that work on the operand's
//! script-number BYTES, and Script numbers have no width limit. Zig's `i64`
//! operators do neither: `5 & 256` is 0 in Zig and aborts on chain. Zig has no
//! operator overloading, so a build step (script_operators_rewrite.zig) rewrites
//! the operators of a contract into calls to this file. Contract source does not
//! change, and values stay `i64`.
//!
//! An operator can leave a stack item that `i64` cannot hold: bytes that are not
//! a minimal number (`1 >> 1` is the byte 00), or a wider number. Such an item is
//! kept in a table, and the `i64` is a HANDLE to it, taken from a band of numbers
//! no contract uses. A handle does not leave a contract method: builtin
//! arguments, state and outputs are checked or converted. Numbers are computed
//! in 512 bits; a wider one panics.
//!
//! Everything here is for the rewritten source, not for contract authors. It
//! imports nothing but std, so it can be tested on its own.

const std = @import("std");

const Wide = i512;
const max_bytes = 65; // a 512-bit magnitude and its sign
const handle_base: i64 = -0x6b3f_9d21_c470_0000;
const handle_band: i64 = 1 << 32;

pub const assert_failure_message = "runar assertion failed";

const Item = struct {
    buf: [max_bytes]u8,
    len: usize,
    /// Null when the bytes are not a minimal number.
    n: ?Wide,

    fn bytes(self: *const Item) []const u8 {
        return self.buf[0..self.len];
    }
};

threadlocal var items: std.ArrayList(Item) = .empty;

fn abort(comptime fmt: []const u8, args: anytype) noreturn {
    // CONTRACT-ABORT: the script fails here.
    std.debug.panic("runar: " ++ fmt, args);
}

fn inBand(v: i64) bool {
    return v >= handle_base and v < handle_base + handle_band;
}

fn encode(n: Wide) Item {
    var it: Item = .{ .buf = undefined, .len = 0, .n = n };
    var magnitude: u512 = @abs(n);
    while (magnitude != 0) : (magnitude >>= 8) {
        it.buf[it.len] = @truncate(magnitude);
        it.len += 1;
    }
    if (it.len == 0) return it;
    if (it.buf[it.len - 1] & 0x80 != 0) {
        it.buf[it.len] = 0;
        it.len += 1;
    }
    if (n < 0) it.buf[it.len - 1] |= 0x80;
    return it;
}

fn decode(bytes: []const u8) Wide {
    var n: Wide = 0;
    var i = bytes.len;
    while (i > 0) {
        i -= 1;
        const top = i + 1 == bytes.len;
        n = (n << 8) | (if (top) bytes[i] & 0x7f else bytes[i]);
    }
    return if (bytes.len > 0 and bytes[bytes.len - 1] & 0x80 != 0) -n else n;
}

fn fromBytes(bytes: []const u8) Item {
    const n = decode(bytes);
    const minimal = encode(n);
    if (std.mem.eql(u8, minimal.bytes(), bytes)) return minimal;
    var it: Item = .{ .buf = undefined, .len = bytes.len, .n = null };
    @memcpy(it.buf[0..bytes.len], bytes);
    return it;
}

fn item(v: i64) Item {
    if (!inBand(v)) return encode(v);
    const i: usize = @intCast(v - handle_base);
    if (i >= items.items.len) reserved(v);
    return items.items[i];
}

fn reserved(v: i64) noreturn {
    abort("{d} is in the range the Script operators reserve; use a different number", .{v});
}

fn toI64(it: Item) i64 {
    if (it.n) |n| {
        if (std.math.cast(i64, n)) |v| {
            if (!inBand(v)) return v;
        }
    }
    if (items.items.len >= handle_band) @panic("runar: too many wide or non-minimal script numbers");
    items.append(std.heap.page_allocator, it) catch @panic("OOM");
    return handle_base + @as(i64, @intCast(items.items.len - 1));
}

/// The value a numeric opcode reads. It fails on bytes that are not a minimal
/// number, as those opcodes do.
fn number(it: Item) Wide {
    return it.n orelse abort(
        "non-minimally encoded script number of {d} bytes: the script fails when it reads this value as a number",
        .{it.len},
    );
}

fn fit(n: Wide) i64 {
    const v = std.math.cast(i64, n) orelse abort("{d} does not fit i64 here", .{n});
    if (inBand(v)) reserved(v);
    return v;
}

fn bitwise(comptime op: []const u8, a: Item, b: Item) Item {
    if (a.len != b.len) abort("'{s}' on operands of {d} and {d} bytes; the opcode needs equal lengths", .{ op, a.len, b.len });
    var out: [max_bytes]u8 = undefined;
    for (a.bytes(), b.bytes(), 0..) |x, y, i| {
        out[i] = switch (op[0]) {
            '&' => x & y,
            '|' => x | y,
            '^' => x ^ y,
            else => @compileError("not a bitwise operator: " ++ op),
        };
    }
    return fromBytes(out[0..a.len]);
}

/// OP_LSHIFT / OP_RSHIFT: the bytes are one big-endian bit string that keeps its
/// length.
fn shift(comptime op: []const u8, a: Item, count: Wide) Item {
    if (count < 0) abort("'{s}' with a negative count", .{op});
    var out: [max_bytes]u8 = @splat(0);
    if (count < a.len * 8) {
        const n: usize = @intCast(count);
        const whole = n / 8;
        const part: u4 = @intCast(n % 8);
        for (0..a.len - whole) |i| {
            if (op[0] == '<') {
                const next: u16 = if (i + whole + 1 < a.len) a.buf[i + whole + 1] else 0;
                out[i] = @truncate((((@as(u16, a.buf[i + whole]) << 8) | next) << part) >> 8);
            } else {
                const previous: u16 = if (i > 0) a.buf[i - 1] else 0;
                out[i + whole] = @truncate(((previous << 8) | a.buf[i]) >> part);
            }
        }
    }
    return fromBytes(out[0..a.len]);
}

fn apply(comptime op: []const u8, a: Item, b: Item) Item {
    if (comptime std.mem.eql(u8, op, "<<") or std.mem.eql(u8, op, ">>")) return shift(op, a, number(b));
    if (comptime std.mem.indexOfScalar(u8, "&|^", op[0]) != null) return bitwise(op, a, b);
    const x = number(a);
    const y = number(b);
    const n = switch (op[0]) {
        '+' => std.math.add(Wide, x, y),
        '-' => std.math.sub(Wide, x, y),
        '*' => std.math.mul(Wide, x, y),
        '/', '%', '@' => blk: {
            if (y == 0) abort("division by zero", .{});
            if (op[0] == '/') break :blk std.math.divTrunc(Wide, x, y);
            break :blk @as(error{Overflow}!Wide, if (op[0] == '%') @rem(x, y) else @mod(x, y));
        },
        else => @compileError("not a Script operator: " ++ op),
    } catch abort("'{s}' gives a number wider than 512 bits", .{op});
    return encode(n);
}

/// The type of `a op b`. Two literals are a Rúnar integer.
fn Result(comptime A: type, comptime B: type) type {
    const T = if (A == comptime_int) B else A;
    return switch (@typeInfo(T)) {
        .comptime_int => i64,
        .int => T,
        else => @compileError("an operator on " ++ @typeName(T) ++ " has no Script counterpart here"),
    };
}

fn load(v: anytype) Item {
    return if (@TypeOf(v) == i64) item(v) else encode(v);
}

fn store(comptime T: type, it: Item) T {
    if (T == i64) return toI64(it);
    return std.math.cast(T, number(it)) orelse abort("the result does not fit " ++ @typeName(T), .{});
}

// ---------------------------------------------------------------------------
// What the rewritten source calls
// ---------------------------------------------------------------------------

pub fn binary(comptime op: []const u8, a: anytype, b: anytype) Result(@TypeOf(a), if (op.len == 2) comptime_int else @TypeOf(b)) {
    const T = Result(@TypeOf(a), if (op.len == 2) comptime_int else @TypeOf(b));
    return store(T, apply(op, load(a), load(b)));
}

pub fn assign(comptime op: []const u8, a: anytype, b: anytype) void {
    a.* = binary(op, a.*, b);
}

pub fn divTrunc(a: anytype, b: anytype) Result(@TypeOf(a), @TypeOf(b)) {
    return binary("/", a, b);
}

pub fn rem(a: anytype, b: anytype) Result(@TypeOf(a), @TypeOf(b)) {
    return binary("%", a, b);
}

/// F-0548: the script of `@mod` is `((a % b) + b) % b`, Zig's floored modulus.
pub fn mod(a: anytype, b: anytype) Result(@TypeOf(a), @TypeOf(b)) {
    return binary("@mod", a, b);
}

pub fn negate(a: anytype) Result(@TypeOf(a), comptime_int) {
    return store(Result(@TypeOf(a), comptime_int), encode(-number(load(a))));
}

pub fn invert(a: anytype) Result(@TypeOf(a), comptime_int) {
    const it = load(a);
    var out: [max_bytes]u8 = undefined;
    for (it.bytes(), 0..) |b, i| out[i] = ~b;
    return store(Result(@TypeOf(a), comptime_int), fromBytes(out[0..it.len]));
}

fn isInteger(comptime T: type) bool {
    return @typeInfo(T) == .int or @typeInfo(T) == .comptime_int;
}

pub fn equal(a: anytype, b: anytype) bool {
    if (comptime isInteger(@TypeOf(a)) and isInteger(@TypeOf(b))) return number(load(a)) == number(load(b));
    return a == b;
}

pub fn compare(comptime op: []const u8, a: anytype, b: anytype) bool {
    const x = number(load(a));
    const y = number(load(b));
    if (comptime std.mem.eql(u8, op, "<")) return x < y;
    if (comptime std.mem.eql(u8, op, "<=")) return x <= y;
    if (comptime std.mem.eql(u8, op, ">")) return x > y;
    if (comptime std.mem.eql(u8, op, ">=")) return x >= y;
    @compileError("not a comparison: " ++ op);
}

/// An argument to a builtin. Builtins take `i64`, so a number that does not fit
/// is refused, and so is a non-minimal one.
pub inline fn argument(a: anytype) @TypeOf(a) {
    return if (@TypeOf(a) == i64) fit(number(item(a))) else a;
}

/// The number `num2bin` or `pack` takes: OP_NUM2BIN and OP_BIN2NUM accept a
/// non-minimal one. It is also what the state continuation writes.
pub inline fn num2binOperand(a: anytype) @TypeOf(a) {
    return if (@TypeOf(a) == i64) settled(a) else a;
}

fn settled(v: i64) i64 {
    if (!inBand(v)) return v;
    const it = item(v);
    return fit(decode(it.bytes()));
}

/// A value an output records: an integer, or a tuple or array of state values.
pub fn output(a: anytype) @TypeOf(a) {
    if (@TypeOf(a) == comptime_int) return a;
    var copy = a;
    eachInteger(&copy, settle);
    return copy;
}

pub fn assert(condition: bool) void {
    // CONTRACT-ABORT: assertion failure IS script-failure semantics.
    if (!condition) @panic(assert_failure_message);
}

/// The bytes `v` occupies on the script stack, as hex. For tests.
pub fn stackHex(v: i64, buf: *[2 * max_bytes]u8) []const u8 {
    const it = item(v);
    for (it.bytes(), 0..) |b, i| {
        buf[2 * i] = "0123456789abcdef"[b >> 4];
        buf[2 * i + 1] = "0123456789abcdef"[b & 15];
    }
    return buf[0 .. 2 * it.len];
}

// ---------------------------------------------------------------------------
// Entering and leaving a public method
// ---------------------------------------------------------------------------

fn settle(v: *i64) void {
    v.* = settled(v.*);
}

fn refuse(v: *i64) void {
    if (inBand(v.*)) reserved(v.*);
}

fn eachInteger(p: anytype, comptime f: fn (*i64) void) void {
    const T = @typeInfo(@TypeOf(p)).pointer.child;
    switch (@typeInfo(T)) {
        .int => if (T == i64) f(p),
        .array => |a| if (a.child == i64 or @typeInfo(a.child) == .array) {
            for (p) |*v| eachInteger(v, f);
        },
        .@"struct" => |info| inline for (comptime std.meta.fieldNames(T), 0..) |name, i| {
            const F = @TypeOf(@field(p.*, name));
            // A constant in a tuple cannot be changed, and is not a result.
            // Zig 0.17 renamed the field list.
            const constant = comptime if (@hasField(@TypeOf(info), "fields")) info.fields[i].is_comptime else info.field_attrs[i].@"comptime";
            if (constant) continue;
            if (F == i64 or @typeInfo(F) == .array) eachInteger(&@field(p.*, name), f);
        },
        else => {},
    }
}

threadlocal var running: std.ArrayList(usize) = .empty;

/// A running public method. When the outermost one of a contract ends, its state
/// holds plain numbers again, as the next spend would read them.
pub const Spend = struct {
    outermost: bool,

    pub fn leave(self: Spend, contract: anytype) void {
        _ = running.pop();
        if (self.outermost) eachInteger(contract, settle);
    }
};

pub fn enter(contract: anytype, args: anytype) Spend {
    const id = @intFromPtr(contract);
    const outermost = std.mem.indexOfScalar(usize, running.items, id) == null;
    if (outermost) {
        eachInteger(contract, refuse);
        inline for (args) |a| {
            if (@TypeOf(a) == i64 and inBand(a)) reserved(a);
        }
    }
    running.append(std.heap.page_allocator, id) catch @panic("OOM");
    return .{ .outermost = outermost };
}
