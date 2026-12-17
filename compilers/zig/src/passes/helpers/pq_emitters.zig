const std = @import("std");
const registry = @import("crypto_builtins.zig");
const crypto_emitters = @import("crypto_emitters.zig");

const Allocator = std.mem.Allocator;

pub const CryptoInstruction = crypto_emitters.CryptoInstruction;

pub const PqEmitterError = error{
    OutOfMemory,
    NotImplemented,
    UnknownParamKey,
};

pub const SLHCodegenParams = struct {
    n: usize,
    h: usize,
    d: usize,
    hp: usize,
    a: usize,
    k: usize,
    w: usize,
    len: usize,
    len1: usize,
    len2: usize,
};

const SLH_WOTS_HASH: usize = 0;
const SLH_WOTS_PK: usize = 1;
const SLH_TREE: usize = 2;
const SLH_FORS_TREE: usize = 3;
const SLH_FORS_ROOTS: usize = 4;

const wots_chain_step_bytes = buildWotsChainStepBytes();
const single_byte_values = buildSingleByteValues();
const be_u32_values = buildBeU32Values();
const zero_bytes_32 = [_]u8{0} ** 32;
const zero_bytes_40 = [_]u8{0} ** 40;
const zero_bytes_48 = [_]u8{0} ** 48;
const two_pow_63_script_num = [_]u8{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00 };
const two_pow_64_script_num = [_]u8{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };

const Builder = struct {
    allocator: Allocator,
    instructions: std.ArrayListUnmanaged(CryptoInstruction) = .empty,

    fn deinit(self: *Builder) void {
        self.instructions.deinit(self.allocator);
    }

    fn emitOp(self: *Builder, op_name: []const u8) PqEmitterError!void {
        try self.instructions.append(self.allocator, .{ .op_name = op_name });
    }

    fn emitPushInt(self: *Builder, value: i64) PqEmitterError!void {
        try self.instructions.append(self.allocator, .{ .push_int = value });
    }

    fn emitPushData(self: *Builder, value: []const u8) PqEmitterError!void {
        try self.instructions.append(self.allocator, .{ .push_data = value });
    }
};

const SLHTracker = struct {
    allocator: Allocator,
    builder: *Builder,
    names: std.ArrayListUnmanaged(?[]const u8) = .empty,

    fn init(allocator: Allocator, builder: *Builder, initial: []const ?[]const u8) PqEmitterError!SLHTracker {
        var tracker = SLHTracker{
            .allocator = allocator,
            .builder = builder,
        };
        try tracker.names.appendSlice(allocator, initial);
        return tracker;
    }

    fn deinit(self: *SLHTracker) void {
        self.names.deinit(self.allocator);
    }

    fn depth(self: *const SLHTracker) usize {
        return self.names.items.len;
    }

    fn has(self: *const SLHTracker, name: []const u8) bool {
        return self.findDepth(name) != null;
    }

    fn findDepth(self: *const SLHTracker, name: []const u8) ?usize {
        var i = self.names.items.len;
        while (i > 0) {
            i -= 1;
            const entry = self.names.items[i] orelse continue;
            if (std.mem.eql(u8, entry, name)) {
                return self.names.items.len - 1 - i;
            }
        }
        return null;
    }

    fn pushName(self: *SLHTracker, name: ?[]const u8) PqEmitterError!void {
        try self.names.append(self.allocator, name);
    }

    fn popName(self: *SLHTracker) void {
        if (self.names.items.len == 0) return;
        _ = self.names.pop();
    }

    fn pushInt(self: *SLHTracker, name: ?[]const u8, value: i64) PqEmitterError!void {
        try self.builder.emitPushInt(value);
        try self.pushName(name);
    }

    fn pushZeroBytes(self: *SLHTracker, name: ?[]const u8, count: usize) PqEmitterError!void {
        switch (count) {
            32 => try self.builder.emitPushData(zero_bytes_32[0..]),
            40 => try self.builder.emitPushData(zero_bytes_40[0..]),
            48 => try self.builder.emitPushData(zero_bytes_48[0..]),
            else => {
                try self.builder.emitPushInt(0);
                try self.builder.emitPushInt(@intCast(count));
                try self.builder.emitOp("OP_NUM2BIN");
            },
        }
        try self.pushName(name);
    }

    fn dup(self: *SLHTracker, name: ?[]const u8) PqEmitterError!void {
        try self.builder.emitOp("OP_DUP");
        try self.pushName(name);
    }

    fn drop(self: *SLHTracker) PqEmitterError!void {
        try self.builder.emitOp("OP_DROP");
        self.popName();
    }

    fn swap(self: *SLHTracker) PqEmitterError!void {
        try self.builder.emitOp("OP_SWAP");
        const len = self.names.items.len;
        if (len >= 2) {
            const tmp = self.names.items[len - 1];
            self.names.items[len - 1] = self.names.items[len - 2];
            self.names.items[len - 2] = tmp;
        }
    }

    fn rot(self: *SLHTracker) PqEmitterError!void {
        try self.builder.emitOp("OP_ROT");
        const len = self.names.items.len;
        if (len >= 3) {
            const idx = len - 3;
            const moved = self.names.orderedRemove(idx);
            try self.names.append(self.allocator, moved);
        }
    }

    fn over(self: *SLHTracker, name: ?[]const u8) PqEmitterError!void {
        try self.builder.emitOp("OP_OVER");
        try self.pushName(name);
    }

    fn roll(self: *SLHTracker, depth_from_top: usize) PqEmitterError!void {
        if (depth_from_top == 0) return;
        if (depth_from_top == 1) return self.swap();
        if (depth_from_top == 2) return self.rot();

        try self.builder.emitPushInt(@intCast(depth_from_top));
        try self.pushName(null);
        try self.builder.emitOp("OP_ROLL");
        self.popName();

        const len = self.names.items.len;
        const idx = len - 1 - depth_from_top;
        const moved = self.names.orderedRemove(idx);
        try self.names.append(self.allocator, moved);
    }

    fn pick(self: *SLHTracker, depth_from_top: usize, name: ?[]const u8) PqEmitterError!void {
        if (depth_from_top == 0) return self.dup(name);
        if (depth_from_top == 1) return self.over(name);

        try self.builder.emitPushInt(@intCast(depth_from_top));
        try self.pushName(null);
        try self.builder.emitOp("OP_PICK");
        self.popName();
        try self.pushName(name);
    }

    fn toTop(self: *SLHTracker, name: []const u8) PqEmitterError!void {
        const depth_from_top = self.findDepth(name) orelse return error.NotImplemented;
        try self.roll(depth_from_top);
    }

    fn copyToTop(self: *SLHTracker, name: []const u8, new_name: ?[]const u8) PqEmitterError!void {
        const depth_from_top = self.findDepth(name) orelse return error.NotImplemented;
        try self.pick(depth_from_top, new_name);
    }

    fn toAlt(self: *SLHTracker) PqEmitterError!void {
        try self.builder.emitOp("OP_TOALTSTACK");
        self.popName();
    }

    fn fromAlt(self: *SLHTracker, name: ?[]const u8) PqEmitterError!void {
        try self.builder.emitOp("OP_FROMALTSTACK");
        try self.pushName(name);
    }

    fn split(self: *SLHTracker, left: ?[]const u8, right: ?[]const u8) PqEmitterError!void {
        try self.builder.emitOp("OP_SPLIT");
        self.popName();
        self.popName();
        try self.pushName(left);
        try self.pushName(right);
    }

    fn cat(self: *SLHTracker, name: ?[]const u8) PqEmitterError!void {
        try self.builder.emitOp("OP_CAT");
        self.popName();
        self.popName();
        try self.pushName(name);
    }

    fn equal(self: *SLHTracker, name: ?[]const u8) PqEmitterError!void {
        try self.builder.emitOp("OP_EQUAL");
        self.popName();
        self.popName();
        try self.pushName(name);
    }

    fn rename(self: *SLHTracker, name: ?[]const u8) void {
        if (self.names.items.len == 0) return;
        self.names.items[self.names.items.len - 1] = name;
    }

    fn consumeProduce(self: *SLHTracker, consume_count: usize, produce: ?[]const u8) PqEmitterError!void {
        var i: usize = 0;
        while (i < consume_count) : (i += 1) self.popName();
        if (produce != null) {
            try self.pushName(produce);
        }
    }
};

fn slhMk(n: usize, h: usize, d: usize, a: usize, k: usize, len2: usize) SLHCodegenParams {
    const len1 = 2 * n;
    return .{
        .n = n,
        .h = h,
        .d = d,
        .hp = h / d,
        .a = a,
        .k = k,
        .w = 16,
        .len = len1 + len2,
        .len1 = len1,
        .len2 = len2,
    };
}

fn buildWotsChainStepBytes() [67][15][2]u8 {
    @setEvalBranchQuota(3000);
    var table: [67][15][2]u8 = undefined;
    for (0..67) |chain_index| {
        for (0..15) |step| {
            table[chain_index][step] = .{ @intCast(chain_index), @intCast(step) };
        }
    }
    return table;
}

fn buildSingleByteValues() [256][1]u8 {
    @setEvalBranchQuota(2000);
    var table: [256][1]u8 = undefined;
    for (0..256) |value| {
        table[value] = .{@intCast(value)};
    }
    return table;
}

fn buildBeU32Values() [256][4]u8 {
    @setEvalBranchQuota(2000);
    var table: [256][4]u8 = undefined;
    for (0..256) |value| {
        table[value] = .{ 0x00, 0x00, 0x00, @intCast(value) };
    }
    return table;
}

fn wotsChainStepBytes(chain_index: usize, step: usize) []const u8 {
    return (&wots_chain_step_bytes[chain_index][step])[0..];
}

pub fn lookupSLHParams(param_key: []const u8) ?SLHCodegenParams {
    if (std.mem.eql(u8, param_key, "SHA2_128s")) return slhMk(16, 63, 7, 12, 14, 3);
    if (std.mem.eql(u8, param_key, "SHA2_128f")) return slhMk(16, 66, 22, 6, 33, 3);
    if (std.mem.eql(u8, param_key, "SHA2_192s")) return slhMk(24, 63, 7, 14, 17, 3);
    if (std.mem.eql(u8, param_key, "SHA2_192f")) return slhMk(24, 66, 22, 8, 33, 3);
    if (std.mem.eql(u8, param_key, "SHA2_256s")) return slhMk(32, 64, 8, 14, 22, 3);
    if (std.mem.eql(u8, param_key, "SHA2_256f")) return slhMk(32, 68, 17, 9, 35, 3);
    return null;
}

pub fn appendReverseN(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
    n: usize,
) PqEmitterError!void {
    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    try appendReverseNToBuilder(&builder, n);
    try list.appendSlice(allocator, builder.instructions.items);
}

fn appendReverseNToBuilder(builder: *Builder, n: usize) PqEmitterError!void {
    if (n <= 1) return;
    var i: usize = 0;
    while (i < n - 1) : (i += 1) {
        try builder.emitPushInt(1);
        try builder.emitOp("OP_SPLIT");
    }
    i = 0;
    while (i < n - 1) : (i += 1) {
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_CAT");
    }
}

pub fn appendBuildADRS18(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
    layer: usize,
    type_: usize,
    chain: usize,
    ta8_depth: usize,
    kp4_depth: ?usize,
) PqEmitterError!void {
    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    try appendBuildADRS18ToBuilder(&builder, layer, type_, chain, ta8_depth, kp4_depth);

    try list.appendSlice(allocator, builder.instructions.items);
}

fn appendBuildADRS18ToBuilder(
    builder: *Builder,
    layer: usize,
    type_: usize,
    chain: usize,
    ta8_depth: usize,
    kp4_depth: ?usize,
) PqEmitterError!void {
    try appendAdrsByteToBuilder(builder, layer);
    try builder.emitPushInt(@intCast(ta8_depth + 1));
    try builder.emitOp("OP_PICK");
    try builder.emitOp("OP_CAT");

    try appendAdrsByteToBuilder(builder, type_);
    try builder.emitOp("OP_CAT");

    if (kp4_depth) |depth| {
        try builder.emitPushInt(@intCast(depth + 1));
        try builder.emitOp("OP_PICK");
    } else {
        try builder.emitPushData(&[_]u8{ 0, 0, 0, 0 });
    }
    try builder.emitOp("OP_CAT");

    try builder.emitPushData(beU32Bytes(chain));
    try builder.emitOp("OP_CAT");
}

fn appendAdrsByteToBuilder(builder: *Builder, value: usize) PqEmitterError!void {
    try builder.emitPushData(singleByteValue(value));
}

pub fn appendBuildADRS(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
    layer: usize,
    type_: usize,
    chain: usize,
    ta8_depth: usize,
    kp4_depth: ?usize,
    use_stack_hash: bool,
) PqEmitterError!void {
    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    try appendBuildADRSToBuilder(&builder, layer, type_, chain, ta8_depth, kp4_depth, use_stack_hash);

    try list.appendSlice(allocator, builder.instructions.items);
}

fn appendBuildADRSToBuilder(
    builder: *Builder,
    layer: usize,
    type_: usize,
    chain: usize,
    ta8_depth: usize,
    kp4_depth: ?usize,
    use_stack_hash: bool,
) PqEmitterError!void {
    if (use_stack_hash) {
        try builder.emitOp("OP_TOALTSTACK");
        try appendBuildADRS18ToBuilder(builder, layer, type_, chain, ta8_depth - 1, if (kp4_depth) |depth| depth - 1 else null);
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_CAT");
    } else {
        try appendBuildADRS18ToBuilder(builder, layer, type_, chain, ta8_depth, kp4_depth);
        try builder.emitPushData(&[_]u8{ 0, 0, 0, 0 });
        try builder.emitOp("OP_CAT");
    }
}

fn appendBytesToUnsignedNumToBuilder(
    builder: *Builder,
    byte_len: usize,
    bit_count: usize,
) PqEmitterError!void {
    if (byte_len > 1) try appendReverseNToBuilder(builder, byte_len);
    try builder.emitPushInt(0);
    try builder.emitPushInt(1);
    try builder.emitOp("OP_NUM2BIN");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_BIN2NUM");
    // Always emit modulus to match TS reference. The TS / Rust / Python /
    // Ruby / Java compilers unconditionally push `1 << bit_count` and OP_MOD;
    // skipping it when bit_count == byte_len*8 (i.e. count is a multiple of
    // eight) produces byte-divergent output for the 256s/256f param sets.
    try appendPowerOfTwoModulusToBuilder(builder, bit_count);
    try builder.emitOp("OP_MOD");
}

fn appendPowerOfTwoModulusToBuilder(builder: *Builder, exponent: usize) PqEmitterError!void {
    if (exponent < 63) {
        try builder.emitPushInt(@intCast(@as(u64, 1) << @intCast(exponent)));
        return;
    }
    if (exponent == 63) {
        try builder.emitPushData(two_pow_63_script_num[0..]);
        return;
    }
    // exponent == 64 is reached for SHA2_256f (h=68, hp=4 → h-hp = 64).
    // 1 << 64 does not fit in i64, so emit the precomputed script-number
    // bytes directly. Larger exponents are not used by any FIPS 205 SHA2 set.
    try builder.emitPushData(two_pow_64_script_num[0..]);
}

fn appendNumToBigEndianToBuilder(builder: *Builder, width: usize) PqEmitterError!void {
    try builder.emitPushInt(@intCast(width));
    try builder.emitOp("OP_NUM2BIN");
    try appendReverseNToBuilder(builder, width);
}

fn appendPreserveTopAndDropBelow(builder: *Builder, drop_count: usize) PqEmitterError!void {
    try builder.emitOp("OP_TOALTSTACK");
    var i: usize = 0;
    while (i + 1 < drop_count) : (i += 2) {
        try builder.emitOp("OP_2DROP");
    }
    if (i < drop_count) {
        try builder.emitOp("OP_DROP");
    }
    try builder.emitOp("OP_FROMALTSTACK");
}

fn emitSLHTRaw(builder: *Builder, n: usize, pk_seed_pad_depth: usize) PqEmitterError!void {
    try builder.emitOp("OP_CAT");
    const pick_depth = pk_seed_pad_depth - 1;
    try builder.emitPushInt(@intCast(pick_depth));
    try builder.emitOp("OP_PICK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_SHA256");
    if (n < 32) {
        try builder.emitPushInt(@intCast(n));
        try builder.emitOp("OP_SPLIT");
        try builder.emitOp("OP_DROP");
    }
}

fn emitSLHOneChainClean(
    builder: *Builder,
    n: usize,
    layer: usize,
    chain_index: usize,
    pk_seed_pad_depth: usize,
    ta8_depth: usize,
    kp4_depth: usize,
) PqEmitterError!void {
    try builder.emitPushInt(15);
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_SUB");
    try builder.emitOp("OP_DUP");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_TOALTSTACK");

    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(@intCast(n));
    try builder.emitOp("OP_SPLIT");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");

    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(15);
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_SUB");

    const psp_chain_depth = pk_seed_pad_depth - 1;
    const ta8_chain_depth = ta8_depth - 1;
    const kp4_chain_depth = kp4_depth - 1;

    try appendBuildADRS18ToBuilder(builder, layer, SLH_WOTS_HASH, chain_index, ta8_chain_depth, kp4_chain_depth);
    try builder.emitOp("OP_TOALTSTACK");

    var then_ops: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
    defer then_ops.deinit(builder.allocator);
    {
        var then_builder = Builder{ .allocator = builder.allocator };
        defer then_builder.deinit();
        try then_builder.emitOp("OP_DUP");
        try then_builder.emitPushInt(4);
        try then_builder.emitOp("OP_NUM2BIN");
        try appendReverseNToBuilder(&then_builder, 4);
        try then_builder.emitOp("OP_FROMALTSTACK");
        try then_builder.emitOp("OP_DUP");
        try then_builder.emitOp("OP_TOALTSTACK");
        try then_builder.emitOp("OP_SWAP");
        try then_builder.emitOp("OP_CAT");
        try then_builder.emitPushInt(3);
        try then_builder.emitOp("OP_ROLL");
        try then_builder.emitOp("OP_CAT");
        try then_builder.emitPushInt(@intCast(psp_chain_depth));
        try then_builder.emitOp("OP_PICK");
        try then_builder.emitOp("OP_SWAP");
        try then_builder.emitOp("OP_CAT");
        try then_builder.emitOp("OP_SHA256");
        if (n < 32) {
            try then_builder.emitPushInt(@intCast(n));
            try then_builder.emitOp("OP_SPLIT");
            try then_builder.emitOp("OP_DROP");
        }
        try then_builder.emitOp("OP_ROT");
        try then_builder.emitOp("OP_1SUB");
        try then_builder.emitOp("OP_ROT");
        try then_builder.emitOp("OP_1ADD");
        try then_ops.appendSlice(builder.allocator, then_builder.instructions.items);
    }

    var j: usize = 0;
    while (j < 15) : (j += 1) {
        try builder.emitOp("OP_OVER");
        try builder.emitOp("OP_0NOTEQUAL");
        try builder.emitOp("OP_IF");
        try builder.instructions.appendSlice(builder.allocator, then_ops.items);
        try builder.emitOp("OP_ENDIF");
    }

    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_ADD");
    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");
    try builder.emitOp("OP_CAT");
}

fn emitSLHWotsAll(
    builder: *Builder,
    p: SLHCodegenParams,
    layer: usize,
) PqEmitterError!void {
    const n = p.n;
    const len1 = p.len1;
    const len2 = p.len2;

    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(0);
    try builder.emitOp("OP_0");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");

    var byte_idx: usize = 0;
    while (byte_idx < n) : (byte_idx += 1) {
        if (byte_idx < n - 1) {
            try builder.emitPushInt(1);
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_SWAP");
        }
        try builder.emitPushInt(0);
        try builder.emitPushInt(1);
        try builder.emitOp("OP_NUM2BIN");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_BIN2NUM");
        try builder.emitOp("OP_DUP");
        try builder.emitPushInt(16);
        try builder.emitOp("OP_DIV");
        try builder.emitOp("OP_SWAP");
        try builder.emitPushInt(16);
        try builder.emitOp("OP_MOD");

        if (byte_idx < n - 1) {
            try builder.emitOp("OP_TOALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_TOALTSTACK");
        } else {
            try builder.emitOp("OP_TOALTSTACK");
        }

        try emitSLHOneChainClean(builder, n, layer, byte_idx * 2, 6, 5, 4);

        if (byte_idx < n - 1) {
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_TOALTSTACK");
        } else {
            try builder.emitOp("OP_FROMALTSTACK");
        }

        try emitSLHOneChainClean(builder, n, layer, byte_idx * 2 + 1, 6, 5, 4);

        if (byte_idx < n - 1) {
            try builder.emitOp("OP_FROMALTSTACK");
        }
    }

    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_DIV");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitPushInt(256);
    try builder.emitOp("OP_DIV");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");

    var ci: usize = 0;
    while (ci < len2) : (ci += 1) {
        try builder.emitOp("OP_TOALTSTACK");
        try builder.emitPushInt(0);
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_FROMALTSTACK");
        try emitSLHOneChainClean(builder, n, layer, len1 + ci, 6, 5, 4);
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_DROP");
    }

    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DROP");
    // Compress -> wotsPk. ta8 at depth 2, kp4 PICKed from depth 1.
    // FIPS 205 Alg. 8 lines 8-11: setTypeAndClear(WOTS_PK) zeroes ADRS bytes
    // 20-31, but the key pair address MUST then be restored. Emitting a zero
    // key-pair address here was half of issue #137.
    try appendBuildADRSToBuilder(builder, layer, SLH_WOTS_PK, 0, 2, 1, false);
    try builder.emitOp("OP_SWAP");
    try emitSLHTRaw(builder, n, 4);
}

fn emitSLHMerkle(
    builder: *Builder,
    p: SLHCodegenParams,
    layer: usize,
) PqEmitterError!void {
    const n = p.n;
    const hp = p.hp;

    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_TOALTSTACK");

    var j: usize = 0;
    while (j < hp) : (j += 1) {
        try builder.emitOp("OP_TOALTSTACK");
        try builder.emitPushInt(@intCast(n));
        try builder.emitOp("OP_SPLIT");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_DUP");
        try builder.emitOp("OP_TOALTSTACK");
        if (j > 0) {
            try builder.emitPushInt(@intCast(@as(usize, 1) << @intCast(j)));
            try builder.emitOp("OP_DIV");
        }
        try builder.emitPushInt(2);
        try builder.emitOp("OP_MOD");

        var mk_tweak_hash: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
        defer mk_tweak_hash.deinit(builder.allocator);
        {
            var inner = Builder{ .allocator = builder.allocator };
            defer inner.deinit();
            try inner.emitOp("OP_FROMALTSTACK");
            try inner.emitOp("OP_DUP");
            try inner.emitOp("OP_TOALTSTACK");
            if (j + 1 > 0) {
                try inner.emitPushInt(@intCast(@as(usize, 1) << @intCast(j + 1)));
                try inner.emitOp("OP_DIV");
            }
            try inner.emitPushInt(4);
            try inner.emitOp("OP_NUM2BIN");
            try appendReverseNToBuilder(&inner, 4);
            try appendBuildADRSToBuilder(&inner, layer, SLH_TREE, j + 1, 4, null, true);
            try inner.emitOp("OP_SWAP");
            try emitSLHTRaw(&inner, n, 5);
            try mk_tweak_hash.appendSlice(builder.allocator, inner.instructions.items);
        }

        try builder.emitOp("OP_IF");
        try builder.emitOp("OP_CAT");
        try builder.instructions.appendSlice(builder.allocator, mk_tweak_hash.items);
        try builder.emitOp("OP_ELSE");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_CAT");
        try builder.instructions.appendSlice(builder.allocator, mk_tweak_hash.items);
        try builder.emitOp("OP_ENDIF");
    }

    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DROP");
}

fn emitSLHFors(builder: *Builder, p: SLHCodegenParams) PqEmitterError!void {
    const n = p.n;
    const a = p.a;
    const k = p.k;

    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_0");
    try builder.emitOp("OP_TOALTSTACK");

    var i: usize = 0;
    while (i < k) : (i += 1) {
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_DUP");
        try builder.emitOp("OP_TOALTSTACK");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_TOALTSTACK");

        const bit_start = i * a;
        const byte_start = bit_start / 8;
        const bit_offset = bit_start % 8;
        // Number of bytes the `a`-bit field spans starting at bit_offset. The
        // prior `a > bits_in_first ? 2 : 1` capped this at 2 bytes, but a field
        // of a>8 bits at an unlucky alignment spans 3 bytes (e.g. a=14,
        // bit_offset in {4,6} for 192s/256s) — matching slh-dsa.ts extractForsIdx,
        // which reads bytes until bitsRead >= a. total_bits = take*8 below then
        // shifts/masks generically.
        const take: usize = (bit_offset + a + 7) / 8;

        if (byte_start > 0) {
            try builder.emitPushInt(@intCast(byte_start));
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_NIP");
        }
        try builder.emitPushInt(@intCast(take));
        try builder.emitOp("OP_SPLIT");
        try builder.emitOp("OP_DROP");
        if (take > 1) try appendReverseNToBuilder(builder, take);
        try builder.emitPushInt(0);
        try builder.emitPushInt(1);
        try builder.emitOp("OP_NUM2BIN");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_BIN2NUM");
        // total_bits = take*8 >= bit_offset + a with the ceil-based take above,
        // so right_shift is never negative; signed i64 math is kept to compute
        // it without usize underflow at the type level. right_shift == 0 skips
        // the OP_DIV, matching the reference tiers.
        const total_bits: i64 = @as(i64, @intCast(take)) * 8;
        const right_shift: i64 = total_bits - @as(i64, @intCast(bit_offset)) - @as(i64, @intCast(a));
        if (right_shift > 0) {
            try builder.emitPushInt(@intCast(@as(usize, 1) << @intCast(right_shift)));
            try builder.emitOp("OP_DIV");
        }
        try builder.emitPushInt(@intCast(@as(usize, 1) << @intCast(a)));
        try builder.emitOp("OP_MOD");
        try builder.emitOp("OP_TOALTSTACK");

        try builder.emitPushInt(@intCast(n));
        try builder.emitOp("OP_SPLIT");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_DUP");
        try builder.emitOp("OP_TOALTSTACK");
        if (i > 0) {
            try builder.emitPushInt(@intCast(i * (@as(usize, 1) << @intCast(a))));
            try builder.emitOp("OP_ADD");
        }
        try builder.emitPushInt(4);
        try builder.emitOp("OP_NUM2BIN");
        try appendReverseNToBuilder(builder, 4);
        try appendBuildADRSToBuilder(builder, 0, SLH_FORS_TREE, 0, 4, 3, true);
        try builder.emitOp("OP_SWAP");
        try emitSLHTRaw(builder, n, 5);

        var j: usize = 0;
        while (j < a) : (j += 1) {
            try builder.emitOp("OP_TOALTSTACK");
            try builder.emitPushInt(@intCast(n));
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_DUP");
            try builder.emitOp("OP_TOALTSTACK");
            if (j > 0) {
                try builder.emitPushInt(@intCast(@as(usize, 1) << @intCast(j)));
                try builder.emitOp("OP_DIV");
            }
            try builder.emitPushInt(2);
            try builder.emitOp("OP_MOD");

            var auth_hash: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
            defer auth_hash.deinit(builder.allocator);
            {
                var inner = Builder{ .allocator = builder.allocator };
                defer inner.deinit();
                try inner.emitOp("OP_FROMALTSTACK");
                try inner.emitOp("OP_DUP");
                try inner.emitOp("OP_TOALTSTACK");
                if (j + 1 > 0) {
                    try inner.emitPushInt(@intCast(@as(usize, 1) << @intCast(j + 1)));
                    try inner.emitOp("OP_DIV");
                }
                const base = i * (@as(usize, 1) << @intCast(a - j - 1));
                if (base > 0) {
                    try inner.emitPushInt(@intCast(base));
                    try inner.emitOp("OP_ADD");
                }
                try inner.emitPushInt(4);
                try inner.emitOp("OP_NUM2BIN");
                try appendReverseNToBuilder(&inner, 4);
                try appendBuildADRSToBuilder(&inner, 0, SLH_FORS_TREE, j + 1, 4, 3, true);
                try inner.emitOp("OP_SWAP");
                try emitSLHTRaw(&inner, n, 5);
                try auth_hash.appendSlice(builder.allocator, inner.instructions.items);
            }

            try builder.emitOp("OP_IF");
            try builder.emitOp("OP_CAT");
            try builder.instructions.appendSlice(builder.allocator, auth_hash.items);
            try builder.emitOp("OP_ELSE");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_CAT");
            try builder.instructions.appendSlice(builder.allocator, auth_hash.items);
            try builder.emitOp("OP_ENDIF");
        }

        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_DROP");
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_TOALTSTACK");
    }

    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_DROP");
    try appendBuildADRSToBuilder(builder, 0, SLH_FORS_ROOTS, 0, 2, 1, false);
    try builder.emitOp("OP_SWAP");
    try emitSLHTRaw(builder, n, 4);
}

// FIPS 205 Section 11.2.1 (the 128s/128f sets only):
//   H_msg(R, PK.seed, PK.root, M) =
//     MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
// For the 192/256 sets FIPS 205 Section 11.2.2 uses MGF1-SHA-512 and SHA-512
// here. This emitter uses the SHA-256 formula for them too (SHA-256-only
// variant, not FIPS 205, #137: Bitcoin Script has no OP_SHA512), so a standard
// 192/256 signature will not verify. See docs/language-reference.md.
// The `R || PK.seed` prefix on the MGF1 seed is mandatory -- it mitigates
// multi-target long-message second-preimage attacks. Omitting it was half of
// issue #137 (the other half was the WOTS_PK key-pair address).
//
// Input:  R(5) pkSeed(4) R(3) pkSeed(2) pkRoot(1) msg(0)
// Output: digest(out_len bytes)
fn emitSLHHmsg(builder: *Builder, out_len: usize) PqEmitterError!void {
    // CAT: R || pkSeed || pkRoot || msg, then SHA-256 -> inner(32B)
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_SHA256");
    // Prepend the mandatory R || PK.seed prefix -> seed(2n+32 B)
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_CAT");

    const blocks = (out_len + 31) / 32;
    if (blocks == 1) {
        try builder.emitPushData(&[_]u8{ 0, 0, 0, 0 });
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SHA256");
        if (out_len < 32) {
            try builder.emitPushInt(@intCast(out_len));
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_DROP");
        }
        return;
    }

    try builder.emitOp("OP_0");
    try builder.emitOp("OP_SWAP");

    var ctr: usize = 0;
    while (ctr < blocks) : (ctr += 1) {
        if (ctr < blocks - 1) try builder.emitOp("OP_DUP");
        try builder.emitPushData(beU32Bytes(ctr));
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SHA256");

        if (ctr == blocks - 1) {
            const rem = out_len - ctr * 32;
            if (rem < 32) {
                try builder.emitPushInt(@intCast(rem));
                try builder.emitOp("OP_SPLIT");
                try builder.emitOp("OP_DROP");
            }
        }

        if (ctr < blocks - 1) {
            try builder.emitOp("OP_ROT");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_SWAP");
        } else {
            // Last block: stack is `resultAcc block`, append block at the END
            // (resultAcc || block). A bare OP_CAT does exactly that (2nd-from-top
            // || top). The prior `swap` here produced `block || resultAcc`, which
            // reversed the final MGF1 block for every digest spanning >1 SHA-256
            // block (all SLH-DSA sets except 128s) — see slh-dsa.ts Hmsg().
            try builder.emitOp("OP_CAT");
        }
    }
}

fn singleByteValue(value: usize) []const u8 {
    return (&single_byte_values[value & 0xff])[0..];
}

fn beU32Bytes(value: usize) []const u8 {
    return (&be_u32_values[value & 0xff])[0..];
}

fn appendWOTSOneChain(builder: *Builder, chain_index: usize) PqEmitterError!void {
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(15);
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_SUB");
    try builder.emitOp("OP_TOALTSTACK");

    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_TOALTSTACK");

    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(32);
    try builder.emitOp("OP_SPLIT");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");

    var j: usize = 0;
    while (j < 15) : (j += 1) {
        try builder.emitOp("OP_DUP");
        try builder.emitOp("OP_0NOTEQUAL");
        try builder.emitOp("OP_IF");
        try builder.emitOp("OP_1SUB");
        try builder.emitOp("OP_ELSE");
        try builder.emitOp("OP_SWAP");
        try builder.emitPushInt(2);
        try builder.emitOp("OP_PICK");
        try builder.emitPushData(wotsChainStepBytes(chain_index, j));
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SHA256");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_ENDIF");
    }
    try builder.emitOp("OP_DROP");

    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_FROMALTSTACK");

    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_ADD");

    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");
    try builder.emitOp("OP_CAT");
}

/// Total WOTS+ signature length in bytes: len (67 chains) * n (32).
const wots_sig_len: i64 = 67 * 32;

pub fn appendVerifyWOTS(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
) PqEmitterError!void {
    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    try builder.emitPushInt(32);
    try builder.emitOp("OP_SPLIT");
    try builder.emitOp("OP_TOALTSTACK");

    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_SHA256");

    try builder.emitOp("OP_SWAP"); // pubSeed msgHash sig

    // R-135: enforce the exact signature length on-chain. The chain loop consumes
    // wots_sig_len bytes via OP_SPLIT and then drops whatever is left, so without
    // this gate `sig || junk` verified identically to `sig`. Short signatures already
    // abort inside OP_SPLIT; this closes the over-long direction. Net stack effect 0.
    try builder.emitOp("OP_SIZE");
    try builder.emitPushInt(wots_sig_len);
    try builder.emitOp("OP_EQUALVERIFY");

    try builder.emitPushInt(0);
    try builder.emitOp("OP_0");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");

    var byte_idx: usize = 0;
    while (byte_idx < 32) : (byte_idx += 1) {
        if (byte_idx < 31) {
            try builder.emitPushInt(1);
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_SWAP");
        }

        try builder.emitPushInt(0);
        try builder.emitPushInt(1);
        try builder.emitOp("OP_NUM2BIN");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_BIN2NUM");
        try builder.emitOp("OP_DUP");
        try builder.emitPushInt(16);
        try builder.emitOp("OP_DIV");
        try builder.emitOp("OP_SWAP");
        try builder.emitPushInt(16);
        try builder.emitOp("OP_MOD");

        if (byte_idx < 31) {
            try builder.emitOp("OP_TOALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_TOALTSTACK");
        } else {
            try builder.emitOp("OP_TOALTSTACK");
        }

        try appendWOTSOneChain(&builder, byte_idx * 2);

        if (byte_idx < 31) {
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_TOALTSTACK");
        } else {
            try builder.emitOp("OP_FROMALTSTACK");
        }

        try appendWOTSOneChain(&builder, byte_idx * 2 + 1);

        if (byte_idx < 31) {
            try builder.emitOp("OP_FROMALTSTACK");
        }
    }

    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");

    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_DIV");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");

    try builder.emitPushInt(256);
    try builder.emitOp("OP_DIV");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");

    var ci: usize = 0;
    while (ci < 3) : (ci += 1) {
        try builder.emitOp("OP_TOALTSTACK");
        try builder.emitPushInt(0);
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_FROMALTSTACK");
        try appendWOTSOneChain(&builder, 64 + ci);
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_DROP");
    }

    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_SHA256");
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_EQUAL");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DROP");

    try list.appendSlice(allocator, builder.instructions.items);
}

pub fn appendVerifySLHDSA(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
    param_key: []const u8,
) PqEmitterError!void {
    const p = lookupSLHParams(param_key) orelse return error.UnknownParamKey;

    const n = p.n;
    const d = p.d;
    const hp = p.hp;
    const k = p.k;
    const a = p.a;
    const len = p.len;
    const fors_sig_len = k * (1 + a) * n;
    const xmss_sig_len = (len + hp) * n;
    const md_len = (k * a + 7) / 8;
    const tree_idx_len = (p.h - hp + 7) / 8;
    const leaf_idx_len = (hp + 7) / 8;
    const digest_len = md_len + tree_idx_len + leaf_idx_len;

    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    var tracker = try SLHTracker.init(allocator, &builder, &[_]?[]const u8{ "msg", "sig", "pubkey" });
    defer tracker.deinit();

    var owned_names: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (owned_names.items) |name| allocator.free(name);
        owned_names.deinit(allocator);
    }

    const NameFactory = struct {
        fn make(alloc: Allocator, owned: *std.ArrayListUnmanaged([]u8), comptime fmt: []const u8, args: anytype) PqEmitterError![]const u8 {
            const name = try std.fmt.allocPrint(alloc, fmt, args);
            errdefer alloc.free(name);
            try owned.append(alloc, name);
            return name;
        }
    };

    // ---- 0. BUG-011: enforce exact signature length on-chain ----
    // Each parameter set has a canonical sig length: n + k*(1+a)*n + d*(len+hp)*n.
    // Without this guard the d xmss-layer split loop silently dropped trailing
    // bytes past layer d-1.
    const expected_sig_len: i64 = @intCast(n + fors_sig_len + d * xmss_sig_len);
    try tracker.toTop("sig");
    try builder.emitOp("OP_SIZE");
    try builder.emitPushInt(expected_sig_len);
    try builder.emitOp("OP_EQUALVERIFY");
    // Net stack effect: 0 (OP_SIZE +1, push +1, OP_EQUALVERIFY -2). Tracker
    // names unchanged — "sig" stays on top.

    try tracker.toTop("pubkey");
    try tracker.pushInt(null, @intCast(n));
    try tracker.split("pkSeed", "pkRoot");

    try tracker.copyToTop("pkSeed", "_psp");
    if (64 > n) {
        try tracker.pushZeroBytes(null, 64 - n);
        try tracker.cat("_pkSeedPad");
    } else {
        tracker.rename("_pkSeedPad");
    }

    try tracker.toTop("sig");
    try tracker.pushInt(null, @intCast(n));
    try tracker.split("R", "sigRest");

    // FIPS 205 Section 11.2.1 needs R and PK.seed TWICE: once inside the inner
    // SHA-256, once as the MGF1 seed prefix. See #137.
    try tracker.copyToTop("R", "_R2");
    try tracker.copyToTop("pkSeed", "_pks2");
    try tracker.copyToTop("R", "_R");
    try tracker.copyToTop("pkSeed", "_pks");
    try tracker.copyToTop("pkRoot", "_pkr");
    try tracker.copyToTop("msg", "_msg");
    try emitSLHHmsg(&builder, digest_len);
    try tracker.consumeProduce(6, "digest");

    try tracker.toTop("digest");
    try tracker.pushInt(null, @intCast(md_len));
    try tracker.split("md", "_drest");

    try tracker.toTop("_drest");
    try tracker.pushInt(null, @intCast(tree_idx_len));
    try tracker.split("_treeBytes", "_leafBytes");

    try tracker.toTop("_treeBytes");
    try appendBytesToUnsignedNumToBuilder(&builder, tree_idx_len, p.h - hp);
    try tracker.consumeProduce(1, "treeIdx");

    try tracker.toTop("_leafBytes");
    try appendBytesToUnsignedNumToBuilder(&builder, leaf_idx_len, hp);
    try tracker.consumeProduce(1, "leafIdx");

    try tracker.copyToTop("treeIdx", "_ti8");
    if (p.h - hp >= 64) {
        // F-034: SHA2_256f's tree index has h - h' = 64 bits, so for about half
        // of all signatures it is >= 2^63 and its minimal script-number
        // encoding needs a 9th (sign) byte: `8 OP_NUM2BIN` fails. Encode in 9
        // bytes and drop the trailing (little-endian) 0x00 sign byte. Only the
        // first conversion needs it: per-layer indices are shifted right by h'.
        try builder.emitPushInt(9);
        try builder.emitOp("OP_NUM2BIN");
        try builder.emitPushInt(8);
        try builder.emitOp("OP_SPLIT");
        try builder.emitOp("OP_DROP");
        try appendReverseNToBuilder(&builder, 8);
    } else {
        try appendNumToBigEndianToBuilder(&builder, 8);
    }
    try tracker.consumeProduce(1, "treeAddr8");

    try tracker.copyToTop("leafIdx", "_li4");
    try appendNumToBigEndianToBuilder(&builder, 4);
    try tracker.consumeProduce(1, "keypair4");

    try tracker.toTop("sigRest");
    try tracker.pushInt(null, @intCast(fors_sig_len));
    try tracker.split("forsSig", "htSigRest");

    try tracker.copyToTop("_pkSeedPad", "_psp");
    try tracker.copyToTop("treeAddr8", "_ta");
    try tracker.copyToTop("keypair4", "_kp");
    try tracker.toTop("forsSig");
    try tracker.toTop("md");
    try emitSLHFors(&builder, p);
    try appendPreserveTopAndDropBelow(&builder, 3);
    try tracker.consumeProduce(5, "forsPk");

    var last_root_name: []const u8 = "forsPk";

    var layer: usize = 0;
    while (layer < d) : (layer += 1) {
        const xsig_name = try NameFactory.make(allocator, &owned_names, "xsig{d}", .{layer});
        const wsig_name = try NameFactory.make(allocator, &owned_names, "wsig{d}", .{layer});
        const auth_name = try NameFactory.make(allocator, &owned_names, "auth{d}", .{layer});
        const wpk_name = try NameFactory.make(allocator, &owned_names, "wpk{d}", .{layer});
        const root_name = try NameFactory.make(allocator, &owned_names, "root{d}", .{layer});

        try tracker.toTop("htSigRest");
        try tracker.pushInt(null, @intCast(xmss_sig_len));
        try tracker.split(xsig_name, "htSigRest");

        try tracker.toTop(xsig_name);
        try tracker.pushInt(null, @intCast(len * n));
        try tracker.split(wsig_name, auth_name);

        try tracker.copyToTop("_pkSeedPad", "_psp");
        try tracker.copyToTop("treeAddr8", "_ta");
        try tracker.copyToTop("keypair4", "_kp");
        try tracker.toTop(wsig_name);
        try tracker.toTop(last_root_name);
        try emitSLHWotsAll(&builder, p, layer);
        try appendPreserveTopAndDropBelow(&builder, 3);
        try tracker.consumeProduce(5, wpk_name);

        try tracker.copyToTop("_pkSeedPad", "_psp");
        try tracker.copyToTop("treeAddr8", "_ta");
        try tracker.copyToTop("keypair4", "_kp");
        try tracker.toTop("leafIdx");
        try tracker.toTop(auth_name);
        try tracker.toTop(wpk_name);
        try emitSLHMerkle(&builder, p, layer);
        try appendPreserveTopAndDropBelow(&builder, 3);
        try tracker.consumeProduce(6, root_name);
        last_root_name = root_name;

        if (layer < d - 1) {
            try tracker.toTop("treeIdx");
            try tracker.dup("_tic");

            try builder.emitPushInt(@intCast(@as(usize, 1) << @intCast(hp)));
            try builder.emitOp("OP_MOD");
            try tracker.consumeProduce(1, "leafIdx");

            try tracker.swap();
            try builder.emitPushInt(@intCast(@as(usize, 1) << @intCast(hp)));
            try builder.emitOp("OP_DIV");
            try tracker.consumeProduce(1, "treeIdx");

            if (tracker.has("treeAddr8")) {
                try tracker.toTop("treeAddr8");
                try tracker.drop();
            }
            try tracker.copyToTop("treeIdx", "_ti8");
            try appendNumToBigEndianToBuilder(&builder, 8);
            try tracker.consumeProduce(1, "treeAddr8");

            if (tracker.has("keypair4")) {
                try tracker.toTop("keypair4");
                try tracker.drop();
            }
            try tracker.copyToTop("leafIdx", "_li4");
            try appendNumToBigEndianToBuilder(&builder, 4);
            try tracker.consumeProduce(1, "keypair4");
        }
    }

    try tracker.toTop(last_root_name);
    try tracker.toTop("pkRoot");
    try tracker.equal("_result");

    try tracker.toTop("_result");
    try tracker.toAlt();

    const leftovers = [_][]const u8{
        "msg", "R", "pkSeed", "htSigRest", "treeIdx", "leafIdx",
        "_pkSeedPad", "treeAddr8", "keypair4",
    };
    for (leftovers) |name| {
        if (tracker.has(name)) {
            try tracker.toTop(name);
            try tracker.drop();
        }
    }
    while (tracker.depth() > 0) {
        try tracker.drop();
    }
    try tracker.fromAlt("_result");

    try list.appendSlice(allocator, builder.instructions.items);
}

// ---------------------------------------------------------------------------
// verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) with the XMSS L-tree.
// Op-for-op port of packages/runar-compiler/src/passes/wots-plus-codegen.ts;
// see that file for the scheme, the stack layout and the size notes.
// Entry: msg(32) sig(2144) pubkey(104)   Exit: bool
// pubkey = pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32)
// ---------------------------------------------------------------------------

const wots_plus_n: usize = 32;
const wots_plus_len: usize = 67;
const wots_plus_len1: usize = 64;
const wots_plus_sig_bytes: i64 = 67 * 32;
const wots_plus_address_bytes: i64 = 20;
/// L-tree levels for 67 leaves: 67, 34, 17, 9, 5, 3, 2.
const wots_plus_ltree_levels: usize = 7;

/// be4(step) || 00 00 00 for chain steps 0..14.
const wots_plus_step_tails = blk: {
    var t: [15][7]u8 = undefined;
    for (0..15) |s| t[s] = .{ 0, 0, 0, @intCast(s), 0, 0, 0 };
    break :blk t;
};

/// be4(height) || be4(index) || 00 00 00 for every L-tree node.
const wots_plus_ltree_tails = blk: {
    @setEvalBranchQuota(10000);
    var t: [wots_plus_ltree_levels][34][11]u8 = undefined;
    for (0..wots_plus_ltree_levels) |h| {
        for (0..34) |i| t[h][i] = .{ 0, 0, 0, @intCast(h), 0, 0, 0, @intCast(i), 0, 0, 0 };
    }
    break :blk t;
};

fn appendWOTSPlusChain(builder: *Builder, chain_index: usize) PqEmitterError!void {
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(15);
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_SUB");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(@intCast(wots_plus_n));
    try builder.emitOp("OP_SPLIT");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitPushInt(2);
    try builder.emitOp("OP_PICK");
    try builder.emitPushData(beU32Bytes(chain_index));
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_SWAP");

    var step: usize = 0;
    while (step < 15) : (step += 1) {
        try builder.emitPushInt(2);
        try builder.emitOp("OP_PICK");
        if (step == 0) {
            try builder.emitOp("OP_NOT");
        } else {
            try builder.emitPushInt(@intCast(step));
            try builder.emitOp("OP_LESSTHANOREQUAL");
        }
        try builder.emitOp("OP_IF");
        try builder.emitOp("OP_OVER");
        try builder.emitPushData((&wots_plus_step_tails[step])[0..]);
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_DUP");
        try builder.emitPushData(singleByteValue(0));
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SHA256");
        try builder.emitOp("OP_SWAP");
        try builder.emitPushData(singleByteValue(1));
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SHA256");
        try builder.emitOp("OP_ROT");
        try builder.emitOp("OP_XOR");
        try builder.emitOp("OP_CAT");
        try builder.emitPushInt(4);
        try builder.emitOp("OP_PICK");
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_SHA256");
        try builder.emitOp("OP_ENDIF");
    }
    try builder.emitOp("OP_NIP");
    try builder.emitOp("OP_NIP");
    var k: usize = 0;
    while (k < 4) : (k += 1) try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_ADD");
    try builder.emitOp("OP_SWAP");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");
    try builder.emitOp("OP_CAT");
}

fn appendWOTSPlusLtree(builder: *Builder) PqEmitterError!void {
    var len: usize = wots_plus_len;
    var height: usize = 0;
    while (len > 1) : (height += 1) {
        var index: usize = 0;
        while (index < len / 2) : (index += 1) {
            try builder.emitPushInt(64);
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_TOALTSTACK");
            try builder.emitPushInt(2);
            try builder.emitOp("OP_PICK");
            try builder.emitPushData((&wots_plus_ltree_tails[height][index])[0..]);
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_DUP");
            try builder.emitPushData(singleByteValue(1));
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_SHA256");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_DUP");
            try builder.emitPushData(singleByteValue(2));
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_SHA256");
            try builder.emitOp("OP_SWAP");
            try builder.emitPushData(singleByteValue(0));
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_SHA256");
            try builder.emitOp("OP_TOALTSTACK");
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_XOR");
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_CAT");
            try builder.emitPushInt(0);
            try builder.emitPushInt(31);
            try builder.emitOp("OP_NUM2BIN");
            try builder.emitPushInt(1);
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_SHA256");
            try builder.emitOp("OP_CAT");
            try builder.emitOp("OP_FROMALTSTACK");
        }
        if (len % 2 == 1) {
            try builder.emitOp("OP_CAT");
        } else {
            try builder.emitOp("OP_DROP");
        }
        try builder.emitOp("OP_0");
        try builder.emitOp("OP_SWAP");
        len = (len + 1) / 2;
    }
}

pub fn appendVerifyWOTSPlus(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
) PqEmitterError!void {
    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    // No pubkey gate: the bytes after offset 72 are the leaf, compared at the
    // end against a 32-byte root, so any other length already fails.
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_SIZE");
    try builder.emitPushInt(@intCast(wots_plus_n));
    try builder.emitOp("OP_EQUALVERIFY");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_ROT");
    try builder.emitPushInt(@intCast(wots_plus_n));
    try builder.emitOp("OP_SPLIT");
    try builder.emitPushInt(wots_plus_address_bytes);
    try builder.emitOp("OP_SPLIT");
    try builder.emitPushInt(wots_plus_address_bytes);
    try builder.emitOp("OP_SPLIT");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitPushInt(0);
    try builder.emitPushInt(32);
    try builder.emitOp("OP_NUM2BIN");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");
    try builder.emitPushInt(0);
    try builder.emitPushInt(31);
    try builder.emitOp("OP_NUM2BIN");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_OVER");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_CAT");
    try builder.emitOp("OP_2SWAP");
    try builder.emitOp("OP_SIZE");
    try builder.emitPushInt(wots_plus_sig_bytes);
    try builder.emitOp("OP_EQUALVERIFY");

    try builder.emitPushInt(0);
    try builder.emitOp("OP_0");
    try builder.emitPushInt(3);
    try builder.emitOp("OP_ROLL");
    var b: usize = 0;
    while (b < wots_plus_n) : (b += 1) {
        const last = b == wots_plus_n - 1;
        if (!last) {
            try builder.emitPushInt(1);
            try builder.emitOp("OP_SPLIT");
            try builder.emitOp("OP_SWAP");
        }
        try builder.emitPushInt(0);
        try builder.emitPushInt(1);
        try builder.emitOp("OP_NUM2BIN");
        try builder.emitOp("OP_CAT");
        try builder.emitOp("OP_BIN2NUM");
        try builder.emitOp("OP_DUP");
        try builder.emitPushInt(16);
        try builder.emitOp("OP_DIV");
        try builder.emitOp("OP_SWAP");
        try builder.emitPushInt(16);
        try builder.emitOp("OP_MOD");
        if (!last) {
            try builder.emitOp("OP_TOALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_TOALTSTACK");
        } else {
            try builder.emitOp("OP_TOALTSTACK");
        }
        try appendWOTSPlusChain(&builder, 2 * b);
        if (!last) {
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_FROMALTSTACK");
            try builder.emitOp("OP_SWAP");
            try builder.emitOp("OP_TOALTSTACK");
        } else {
            try builder.emitOp("OP_FROMALTSTACK");
        }
        try appendWOTSPlusChain(&builder, 2 * b + 1);
        if (!last) try builder.emitOp("OP_FROMALTSTACK");
    }

    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitOp("OP_DUP");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_DIV");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");
    try builder.emitPushInt(256);
    try builder.emitOp("OP_DIV");
    try builder.emitPushInt(16);
    try builder.emitOp("OP_MOD");
    try builder.emitOp("OP_TOALTSTACK");
    var c: usize = 0;
    while (c < 3) : (c += 1) {
        try builder.emitOp("OP_TOALTSTACK");
        try builder.emitPushInt(0);
        try builder.emitOp("OP_FROMALTSTACK");
        try builder.emitOp("OP_FROMALTSTACK");
        try appendWOTSPlusChain(&builder, wots_plus_len1 + c);
        try builder.emitOp("OP_SWAP");
        try builder.emitOp("OP_DROP");
    }
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_DROP");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_ROT");
    try builder.emitOp("OP_2DROP");

    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_SWAP");
    try builder.emitOp("OP_0");
    try builder.emitOp("OP_SWAP");
    try appendWOTSPlusLtree(&builder);
    try builder.emitOp("OP_FROMALTSTACK");
    try builder.emitOp("OP_EQUAL");
    try builder.emitOp("OP_NIP");
    try builder.emitOp("OP_NIP");

    try list.appendSlice(allocator, builder.instructions.items);
}

pub fn appendBuiltinInstructions(
    list: *std.ArrayListUnmanaged(CryptoInstruction),
    allocator: Allocator,
    builtin: registry.CryptoBuiltin,
) PqEmitterError!void {
    return switch (builtin) {
        .verify_wots => appendVerifyWOTS(list, allocator),
        .verify_wots_plus => appendVerifyWOTSPlus(list, allocator),
        .verify_slhdsa_sha2_128s,
        .verify_slhdsa_sha2_128f,
        .verify_slhdsa_sha2_192s,
        .verify_slhdsa_sha2_192f,
        .verify_slhdsa_sha2_256s,
        .verify_slhdsa_sha2_256f,
        => appendVerifySLHDSA(list, allocator, registry.slhDsaParamKey(builtin).?),
        else => error.NotImplemented,
    };
}

test "verifyWOTS emits a real instruction sequence" {
    const allocator = std.testing.allocator;
    var list: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
    defer list.deinit(allocator);

    try appendVerifyWOTS(&list, allocator);

    try std.testing.expect(list.items.len > 100);
    try std.testing.expectEqualDeep(CryptoInstruction{ .push_int = 32 }, list.items[0]);
    try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_SPLIT" }, list.items[1]);
    try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_DROP" }, list.items[list.items.len - 1]);
}

test "SLH params lookup covers all SHA2 families" {
    const p128s = lookupSLHParams("SHA2_128s").?;
    try std.testing.expectEqual(@as(usize, 16), p128s.n);
    try std.testing.expectEqual(@as(usize, 35), p128s.len);

    const p256f = lookupSLHParams("SHA2_256f").?;
    try std.testing.expectEqual(@as(usize, 32), p256f.n);
    try std.testing.expectEqual(@as(usize, 17), p256f.d);

    try std.testing.expectEqual(@as(?SLHCodegenParams, null), lookupSLHParams("SHA2_999x"));
}

// F-034: every parameter set must match FIPS 205 Table 2. SHA2_256f shipped
// FORS height a=8 (48,736-byte signature) in all 7 tiers; FIPS 205 says a=9
// (49,856 bytes), so the compiled verifier rejected every honest 256f signature
// at its OP_SIZE gate. Proves the table and the emitted exact-length gate; does
// NOT prove a real signature verifies (that is the real-crypto witness
// conformance/witnesses/real-crypto/post-quantum-slhdsa-256f.json).
test "SLH params match FIPS 205 Table 2 and the OP_SIZE gate demands the FIPS signature size" {
    const allocator = std.testing.allocator;
    const Row = struct { key: []const u8, dims: [6]usize, sig_len: i64 };
    const rows = [_]Row{
        .{ .key = "SHA2_128s", .dims = .{ 16, 63, 7, 9, 12, 14 }, .sig_len = 7856 },
        .{ .key = "SHA2_128f", .dims = .{ 16, 66, 22, 3, 6, 33 }, .sig_len = 17088 },
        .{ .key = "SHA2_192s", .dims = .{ 24, 63, 7, 9, 14, 17 }, .sig_len = 16224 },
        .{ .key = "SHA2_192f", .dims = .{ 24, 66, 22, 3, 8, 33 }, .sig_len = 35664 },
        .{ .key = "SHA2_256s", .dims = .{ 32, 64, 8, 8, 14, 22 }, .sig_len = 29792 },
        .{ .key = "SHA2_256f", .dims = .{ 32, 68, 17, 4, 9, 35 }, .sig_len = 49856 },
    };
    for (rows) |row| {
        const p = lookupSLHParams(row.key).?;
        try std.testing.expectEqual(row.dims, [6]usize{ p.n, p.h, p.d, p.hp, p.a, p.k });

        var list: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
        defer list.deinit(allocator);
        try appendVerifySLHDSA(&list, allocator, row.key);
        try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_SIZE" }, list.items[1]);
        try std.testing.expectEqualDeep(CryptoInstruction{ .push_int = row.sig_len }, list.items[2]);
    }
}

test "runtime ADRS helpers emit concatenation pipeline" {
    const allocator = std.testing.allocator;
    var list: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
    defer list.deinit(allocator);

    try appendBuildADRS18(&list, allocator, 3, 4, 5, 2, null);
    try std.testing.expect(list.items.len >= 8);
    try std.testing.expectEqualDeep(CryptoInstruction{ .push_data = &.{0x03} }, list.items[0]);
    try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_CAT" }, list.items[list.items.len - 1]);
}

test "zero padding uses direct byte pushes for SLH widths" {
    const allocator = std.testing.allocator;
    var builder = Builder{ .allocator = allocator };
    defer builder.deinit();

    var tracker = try SLHTracker.init(allocator, &builder, &.{});
    defer tracker.deinit();

    try tracker.pushZeroBytes("_zeros", 48);

    try std.testing.expectEqual(@as(usize, 1), builder.instructions.items.len);
    try std.testing.expectEqualDeep(CryptoInstruction{ .push_data = zero_bytes_48[0..] }, builder.instructions.items[0]);
}

test "verifySLHDSA emits a real instruction sequence for SHA2_128s" {
    const allocator = std.testing.allocator;
    var list: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
    defer list.deinit(allocator);

    try appendVerifySLHDSA(&list, allocator, "SHA2_128s");

    try std.testing.expect(list.items.len > 500);

    var saw_roll = false;
    var saw_equal = false;
    for (list.items) |inst| {
        switch (inst) {
            .op_name => |name| {
                if (std.mem.eql(u8, name, "OP_ROLL")) saw_roll = true;
                if (std.mem.eql(u8, name, "OP_EQUAL")) saw_equal = true;
            },
            else => {},
        }
    }
    try std.testing.expect(saw_roll);
    try std.testing.expect(saw_equal);
}

test "verifySLHDSA emits sequences for every SHA2 parameter family" {
    const allocator = std.testing.allocator;
    const param_keys = [_][]const u8{
        "SHA2_128s",
        "SHA2_128f",
        "SHA2_192s",
        "SHA2_192f",
        "SHA2_256s",
        "SHA2_256f",
    };

    for (param_keys) |param_key| {
        var list: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
        defer list.deinit(allocator);

        try appendVerifySLHDSA(&list, allocator, param_key);

        try std.testing.expect(list.items.len > 500);

        // BUG-011 prologue: toTop("sig") (OP_SWAP), OP_SIZE, push expected_sig_len,
        // OP_EQUALVERIFY. Assert the exact-length signature guard is emitted up front
        // for every parameter family.
        const p = lookupSLHParams(param_key).?;
        const expected_sig_len: i64 = @intCast(p.n + p.k * (1 + p.a) * p.n + p.d * (p.len + p.hp) * p.n);
        try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_SWAP" }, list.items[0]);
        try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_SIZE" }, list.items[1]);
        try std.testing.expectEqualDeep(CryptoInstruction{ .push_int = expected_sig_len }, list.items[2]);
        try std.testing.expectEqualDeep(CryptoInstruction{ .op_name = "OP_EQUALVERIFY" }, list.items[3]);

        var saw_equal = false;
        for (list.items) |inst| {
            switch (inst) {
                .op_name => |name| {
                    if (std.mem.eql(u8, name, "OP_EQUAL")) saw_equal = true;
                },
                else => {},
            }
        }
        try std.testing.expect(saw_equal);
    }
}

test "builtin dispatch covers all SLH-DSA variants" {
    const allocator = std.testing.allocator;
    const builtins = [_]registry.CryptoBuiltin{
        .verify_slhdsa_sha2_128s,
        .verify_slhdsa_sha2_128f,
        .verify_slhdsa_sha2_192s,
        .verify_slhdsa_sha2_192f,
        .verify_slhdsa_sha2_256s,
        .verify_slhdsa_sha2_256f,
    };

    for (builtins) |builtin| {
        var list: std.ArrayListUnmanaged(CryptoInstruction) = .empty;
        defer list.deinit(allocator);

        try appendBuiltinInstructions(&list, allocator, builtin);
        try std.testing.expect(list.items.len > 500);
    }
}
