const std = @import("std");
const bsvz = @import("bsvz");

pub const Int = i64;
pub const Bigint = i64;
/// N-182: a 256-bit unsigned integer, the native spelling for a full EC
/// coordinate (ecPointX / ecPointY / ecMakePoint). Mirrors Go's
/// runar.BigintBig; every .runar.zig parser maps it to the AST type bigint.
/// Unsigned (not i256) because secp256k1 coordinates exceed 2^255.
pub const BigintBig = u256;
pub const PubKey = []const u8;
pub const Sig = []const u8;
pub const Addr = []const u8;
pub const ByteString = []const u8;
pub const Sha256 = []const u8;
/// Alias for Sha256. Cross-language parity with the Go SDK, where the type
/// had to be renamed to Sha256Digest to free the identifier `Sha256` for a
/// real hash function.
pub const Sha256Digest = Sha256;
pub const Ripemd160 = []const u8;
pub const SigHashPreimage = []const u8;
pub const RabinSig = []const u8;
pub const RabinPubKey = []const u8;
pub const Point = []const u8;
pub const P256Point = ByteString;
pub const P384Point = ByteString;

pub fn Readonly(comptime T: type) type {
    return T;
}

/// N-093: the native `.runar.zig` spelling of the `@embedAlways` directive
/// (`deployTag: runar.EmbedAlways(runar.ByteString)`), composable with
/// `Readonly` in either order. The Rúnar compiler keeps such a readonly field
/// in the locking script even when no method reads it; natively it is just
/// `T`.
pub fn EmbedAlways(comptime T: type) type {
    return T;
}

/// N-093: the native `.runar.zig` spelling of the `@sighash` directive, written
/// in place of a public method's `void` return type
/// (`pub fn spendSingle(...) runar.Sighash("SINGLE|FORKID") { ... }`). The
/// Rúnar compiler reads `flags` as the BIP-143 sighash type the method commits
/// to; natively the method still returns `void`.
pub fn Sighash(comptime flags: []const u8) type {
    _ = flags;
    return void;
}

pub const OutputValue = union(enum) {
    bigint: Bigint,
    boolean: bool,
    bytes: ByteString,

    pub fn deinit(self: OutputValue, allocator: std.mem.Allocator) void {
        switch (self) {
            .bytes => |bytes| allocator.free(bytes),
            else => {},
        }
    }
};

pub const OutputSnapshot = struct {
    satoshis: Bigint,
    values: []OutputValue,
    stateScript: ByteString,
    continuationScript: ByteString,

    pub fn deinit(self: *OutputSnapshot, allocator: std.mem.Allocator) void {
        for (self.values) |value| value.deinit(allocator);
        allocator.free(self.values);
        if (self.stateScript.len != 0) allocator.free(self.stateScript);
        if (self.continuationScript.len != 0) allocator.free(self.continuationScript);
        self.* = .{
            .satoshis = 0,
            .values = &.{},
            .stateScript = &.{},
            .continuationScript = &.{},
        };
    }
};

pub const SmartContract = struct {};

/// UnsafeSmartContract is the base struct for stateless Rúnar contracts that
/// need the raw-script escape hatch (`asm`). Embed (or assign as the parent
/// marker on Zig-DSL contracts) so the Rúnar compiler routes the source
/// through the `UnsafeSmartContract` parent-class branch. Like
/// `SmartContract`, all properties must be readonly — `UnsafeSmartContract`
/// trades the type-checked subset only for the bytes inside `asm` calls, not
/// for mutable state. Use `StatefulSmartContract` for mutable state.
pub const UnsafeSmartContract = struct {};

/// Structured argument for the `asm` compiler intrinsic. The Rúnar Zig-DSL
/// frontend intercepts `asm(...)` calls at parse time and lowers them to a
/// `raw_script` ANF node; this struct only exists so native `zig build test`
/// compilation of contract source succeeds.
pub const AsmArgs = struct {
    /// Even-length hex string of raw Bitcoin Script opcode bytes to embed
    /// verbatim. The compiler does not re-encode or validate the semantics
    /// of these bytes — only that the string is valid hex with an even
    /// length.
    body: []const u8,
    /// Number of stack items the embedded bytes consume on entry. Defaults
    /// to 0.
    in_arity: i64 = 0,
    /// Number of stack items the embedded bytes leave on exit. Defaults to
    /// 1 so the common "terminal value of a public method" case works
    /// without ceremony.
    out_arity: i64 = 1,
};

/// Embeds a raw Bitcoin Script byte sequence in a contract method. Only
/// callable from inside a contract that uses `UnsafeSmartContract` as the
/// parent marker — the compiler enforces this. The Zig-DSL surface spelling
/// is the positional form `asm(body, in_arity, out_arity)`; the compiler
/// normalises every frontend to the same `raw_script` ANF node.
///
/// This runtime stub panics: `asm` is a compile-time intrinsic and cannot be
/// executed off-chain.
pub fn asm_(body: []const u8, in_arity: i64, out_arity: i64) void {
    _ = body;
    _ = in_arity;
    _ = out_arity;
    @panic("asm() cannot be called at runtime — compile this contract with the Rúnar compiler");
}

pub const StatefulSmartContractError = error{
    UnsupportedOutputValue,
};

pub const StatefulRuntimeError = std.mem.Allocator.Error || StatefulSmartContractError;

pub const StatefulSmartContract = struct {
    allocator: std.mem.Allocator,
    txPreimage: SigHashPreimage,
    _outputs: std.ArrayListUnmanaged(OutputSnapshot),
    _current_state_script: ByteString,
    _continuation_prefix: ByteString,
    _continuation_suffix: ByteString,

    pub fn init(allocator: std.mem.Allocator) StatefulSmartContract {
        return .{
            .allocator = allocator,
            .txPreimage = &.{},
            ._outputs = .empty,
            ._current_state_script = &.{},
            ._continuation_prefix = &.{},
            ._continuation_suffix = &.{},
        };
    }

    pub fn deinit(self: *StatefulSmartContract) void {
        self.resetOutputs();
        self.clearCurrentStateScript();
        self.clearContinuationEnvelope();
    }

    pub fn outputs(self: *const StatefulSmartContract) []const OutputSnapshot {
        return self._outputs.items;
    }

    pub fn hashOutputs(self: *const StatefulSmartContract) StatefulRuntimeError!Sha256 {
        const output_views = try buildBsvzOutputViews(self.allocator, self._outputs.items);
        defer self.allocator.free(output_views);

        const digest = try bsvz.transaction.Output.hashAll(self.allocator, output_views);
        return try self.allocator.dupe(u8, &digest.bytes);
    }

    pub fn setTxPreimage(self: *StatefulSmartContract, tx_preimage: SigHashPreimage) !void {
        // Copy first: `tx_preimage` may be a view of the current one.
        const copy = try self.allocator.dupe(u8, tx_preimage);
        if (self.txPreimage.len != 0) self.allocator.free(self.txPreimage);
        self.txPreimage = copy;
    }

    pub fn resetOutputs(self: *StatefulSmartContract) void {
        if (self.txPreimage.len != 0) {
            self.allocator.free(self.txPreimage);
            self.txPreimage = &.{};
        }
        for (self._outputs.items) |*output| output.deinit(self.allocator);
        self._outputs.deinit(self.allocator);
        self._outputs = .empty;
    }

    pub fn setCurrentStateScript(self: *StatefulSmartContract, state_script: ByteString) StatefulRuntimeError!void {
        self.clearCurrentStateScript();
        self._current_state_script = try self.allocator.dupe(u8, state_script);
    }

    pub fn setCurrentStateValues(self: *StatefulSmartContract, values: anytype) StatefulRuntimeError!void {
        const serialized = try serializeTestStateValues(self.allocator, values);
        errdefer self.allocator.free(serialized);
        try self.setCurrentStateScript(serialized);
        self.allocator.free(serialized);
    }

    pub fn clearCurrentStateScript(self: *StatefulSmartContract) void {
        if (self._current_state_script.len != 0) {
            self.allocator.free(self._current_state_script);
            self._current_state_script = &.{};
        }
    }

    pub fn setContinuationEnvelope(
        self: *StatefulSmartContract,
        prefix: ByteString,
        suffix: ByteString,
    ) StatefulRuntimeError!void {
        self.clearContinuationEnvelope();
        self._continuation_prefix = try self.allocator.dupe(u8, prefix);
        errdefer {
            self.allocator.free(self._continuation_prefix);
            self._continuation_prefix = &.{};
        }
        self._continuation_suffix = try self.allocator.dupe(u8, suffix);
    }

    pub fn clearContinuationEnvelope(self: *StatefulSmartContract) void {
        if (self._continuation_prefix.len != 0) {
            self.allocator.free(self._continuation_prefix);
            self._continuation_prefix = &.{};
        }
        if (self._continuation_suffix.len != 0) {
            self.allocator.free(self._continuation_suffix);
            self._continuation_suffix = &.{};
        }
    }

    pub fn addOutput(self: *StatefulSmartContract, satoshis: Bigint, values: anytype) StatefulRuntimeError!void {
        const copied_values = try duplicateTupleValues(self.allocator, values);
        errdefer freeOutputValues(self.allocator, copied_values);
        const state_script = try serializeOutputValueSlice(self.allocator, copied_values);
        errdefer self.allocator.free(state_script);
        const continuation_script = try wrapContinuationScript(
            self.allocator,
            self._continuation_prefix,
            state_script,
            self._continuation_suffix,
        );
        errdefer self.allocator.free(continuation_script);
        try self._outputs.append(self.allocator, .{
            .satoshis = satoshis,
            .values = copied_values,
            .stateScript = state_script,
            .continuationScript = continuation_script,
        });
    }

    pub fn addRawOutput(self: *StatefulSmartContract, satoshis: Bigint, script_bytes: ByteString) StatefulRuntimeError!void {
        const copied_values = try self.allocator.alloc(OutputValue, 0);
        errdefer self.allocator.free(copied_values);
        const continuation_script = try self.allocator.dupe(u8, script_bytes);
        errdefer self.allocator.free(continuation_script);
        try self._outputs.append(self.allocator, .{
            .satoshis = satoshis,
            .values = copied_values,
            .stateScript = &.{},
            .continuationScript = continuation_script,
        });
    }

    /// Record an extra transaction output that is NOT a state continuation.
    /// Wire shape matches addRawOutput; the compiler-emitted continuation
    /// hash places these outputs after state outputs and before the change
    /// output, preserving declaration order.
    pub fn addDataOutput(self: *StatefulSmartContract, satoshis: Bigint, script_bytes: ByteString) StatefulRuntimeError!void {
        return self.addRawOutput(satoshis, script_bytes);
    }

    pub fn getStateScript(self: *const StatefulSmartContract) ByteString {
        return self._current_state_script;
    }
};

pub const StatefulContext = struct {
    runtime: *StatefulSmartContract,
    txPreimage: SigHashPreimage,

    pub fn init(runtime: *StatefulSmartContract, tx_preimage: SigHashPreimage) StatefulRuntimeError!StatefulContext {
        runtime.resetOutputs();
        try runtime.setTxPreimage(tx_preimage);
        return .{
            .runtime = runtime,
            .txPreimage = runtime.txPreimage,
        };
    }

    pub fn addOutput(self: StatefulContext, satoshis: Bigint, values: anytype) void {
        self.runtime.addOutput(satoshis, values) catch @panic("failed to record output");
    }

    pub fn addRawOutput(self: StatefulContext, satoshis: Bigint, script_bytes: ByteString) void {
        self.runtime.addRawOutput(satoshis, script_bytes) catch @panic("failed to record raw output");
    }

    pub fn addDataOutput(self: StatefulContext, satoshis: Bigint, script_bytes: ByteString) void {
        self.runtime.addDataOutput(satoshis, script_bytes) catch @panic("failed to record data output");
    }

    pub fn getStateScript(self: StatefulContext) ByteString {
        return self.runtime.getStateScript();
    }

    pub fn outputs(self: StatefulContext) []const OutputSnapshot {
        return self.runtime.outputs();
    }

    pub fn hashOutputs(self: StatefulContext) StatefulRuntimeError!Sha256 {
        return self.runtime.hashOutputs();
    }
};

fn duplicateTupleValues(allocator: std.mem.Allocator, values: anytype) StatefulRuntimeError![]OutputValue {
    const Values = @TypeOf(values);
    const info = @typeInfo(Values);
    if (info != .@"struct" or !info.@"struct".is_tuple) {
        @compileError("addOutput expects a tuple literal like .{ value1, value2 }");
    }

    const fields = info.@"struct".fields;
    var copied = try allocator.alloc(OutputValue, fields.len);
    inline for (fields, 0..) |_, index| {
        copied[index] = try outputValueFrom(allocator, values[index]);
    }
    return copied;
}

pub fn serializeTestStateValues(allocator: std.mem.Allocator, values: anytype) StatefulRuntimeError![]u8 {
    const copied = try duplicateTupleValues(allocator, values);
    defer freeOutputValues(allocator, copied);
    return serializeOutputValueSlice(allocator, copied);
}

pub fn wrapTestContinuationScript(
    allocator: std.mem.Allocator,
    prefix: ByteString,
    values: anytype,
    suffix: ByteString,
) StatefulRuntimeError![]u8 {
    const state_script = try serializeTestStateValues(allocator, values);
    defer allocator.free(state_script);
    return wrapContinuationScript(allocator, prefix, state_script, suffix);
}

fn outputValueFrom(allocator: std.mem.Allocator, value: anytype) StatefulRuntimeError!OutputValue {
    const Value = @TypeOf(value);
    return switch (@typeInfo(Value)) {
        .bool => .{ .boolean = value },
        .int, .comptime_int => .{ .bigint = std.math.cast(i64, value) orelse return error.UnsupportedOutputValue },
        .pointer, .array => .{ .bytes = try allocator.dupe(u8, asByteSlice(value) orelse return error.UnsupportedOutputValue) },
        else => error.UnsupportedOutputValue,
    };
}

fn asByteSlice(value: anytype) ?[]const u8 {
    const Value = @TypeOf(value);
    return switch (@typeInfo(Value)) {
        .pointer => |pointer| switch (pointer.size) {
            .slice => if (pointer.child == u8) value else null,
            .one => switch (@typeInfo(pointer.child)) {
                .array => |array| if (array.child == u8) value[0..] else null,
                else => null,
            },
            else => null,
        },
        .array => |array| if (array.child == u8) value[0..] else null,
        else => null,
    };
}

fn freeOutputValues(allocator: std.mem.Allocator, values: []OutputValue) void {
    for (values) |value| value.deinit(allocator);
    allocator.free(values);
}

// Not the on-chain state encoding; see README section 13a (F-1742).
const test_state_magic = "rnrt";

fn serializeOutputValueSlice(allocator: std.mem.Allocator, values: []const OutputValue) StatefulRuntimeError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, test_state_magic);
    try appendU32(&out, allocator, @intCast(values.len));
    for (values) |value| {
        switch (value) {
            .bigint => |bigint| {
                try out.append(allocator, 0x01);
                var encoded: [8]u8 = undefined;
                std.mem.writeInt(i64, encoded[0..], bigint, .big);
                try out.appendSlice(allocator, &encoded);
            },
            .boolean => |boolean| {
                try out.append(allocator, 0x02);
                try out.append(allocator, if (boolean) 1 else 0);
            },
            .bytes => |bytes| {
                try out.append(allocator, 0x03);
                try appendU32(&out, allocator, @intCast(bytes.len));
                try out.appendSlice(allocator, bytes);
            },
        }
    }

    return out.toOwnedSlice(allocator);
}

fn wrapContinuationScript(
    allocator: std.mem.Allocator,
    prefix: ByteString,
    state_script: ByteString,
    suffix: ByteString,
) StatefulRuntimeError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, prefix);
    try out.appendSlice(allocator, state_script);
    try out.appendSlice(allocator, suffix);

    return out.toOwnedSlice(allocator);
}

fn serializeRecordedOutput(allocator: std.mem.Allocator, output: OutputSnapshot) StatefulRuntimeError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try appendRecordedOutput(&out, allocator, output);
    return out.toOwnedSlice(allocator);
}

fn buildBsvzOutputViews(
    allocator: std.mem.Allocator,
    outputs: []const OutputSnapshot,
) StatefulRuntimeError![]bsvz.transaction.Output {
    const views = try allocator.alloc(bsvz.transaction.Output, outputs.len);
    for (outputs, 0..) |output, index| {
        views[index] = .{
            .satoshis = output.satoshis,
            .locking_script = bsvz.script.Script.init(output.continuationScript),
        };
    }
    return views;
}

fn appendRecordedOutput(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    output: OutputSnapshot,
) StatefulRuntimeError!void {
    var satoshis_bytes: [8]u8 = undefined;
    std.mem.writeInt(i64, &satoshis_bytes, output.satoshis, .little);
    try out.appendSlice(allocator, &satoshis_bytes);

    var length_bytes: [9]u8 = undefined;
    const length_len = bsvz.primitives.varint.VarInt.encodeInto(length_bytes[0..], output.continuationScript.len) catch unreachable;
    try out.appendSlice(allocator, length_bytes[0..length_len]);
    try out.appendSlice(allocator, output.continuationScript);
}

fn appendU32(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u32) !void {
    var encoded: [4]u8 = undefined;
    std.mem.writeInt(u32, encoded[0..], value, .big);
    try out.appendSlice(allocator, &encoded);
}

test "stateful runtime records and resets outputs" {
    var runtime = StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();

    try runtime.addOutput(10, .{ "alice", @as(i64, 7), true });
    try runtime.addRawOutput(5, "raw-script");
    try std.testing.expectEqual(@as(usize, 2), runtime.outputs().len);
    try std.testing.expectEqual(@as(i64, 10), runtime.outputs()[0].satoshis);
    try std.testing.expect(runtime.outputs()[0].stateScript.len != 0);
    try std.testing.expectEqualSlices(u8, runtime.outputs()[0].stateScript, runtime.outputs()[0].continuationScript);
    try std.testing.expectEqualStrings("alice", switch (runtime.outputs()[0].values[0]) {
        .bytes => |bytes| bytes,
        else => return error.TestUnexpectedResult,
    });
    try std.testing.expectEqual(@as(i64, 5), runtime.outputs()[1].satoshis);
    try std.testing.expectEqual(@as(usize, 0), runtime.outputs()[1].stateScript.len);
    try std.testing.expectEqualSlices(u8, "raw-script", runtime.outputs()[1].continuationScript);

    runtime.resetOutputs();
    try std.testing.expectEqual(@as(usize, 0), runtime.outputs().len);
}

test "Readonly returns the wrapped type unchanged" {
    try std.testing.expect(Readonly(i64) == i64);
}

test "EmbedAlways returns the wrapped type unchanged and Sighash is void" {
    try std.testing.expect(EmbedAlways(i64) == i64);
    try std.testing.expect(Readonly(EmbedAlways([3]i64)) == [3]i64);
    try std.testing.expect(Sighash("SINGLE|FORKID") == void);
}

test "StatefulContext exposes txPreimage and mutating output helpers" {
    var runtime = StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();

    const ctx = try StatefulContext.init(&runtime, "preimage");
    try std.testing.expectEqualStrings("preimage", ctx.txPreimage);

    ctx.addOutput(21, .{ "alice", @as(i64, 7) });
    ctx.addRawOutput(22, "raw-script");
    try std.testing.expectEqual(@as(usize, 2), ctx.outputs().len);
    try std.testing.expectEqual(@as(i64, 21), ctx.outputs()[0].satoshis);
    try std.testing.expectEqualSlices(u8, "raw-script", ctx.outputs()[1].continuationScript);
    const output_hash = try ctx.hashOutputs();
    defer std.testing.allocator.free(output_hash);
    try std.testing.expectEqual(@as(usize, 32), output_hash.len);
}

test "addDataOutput records output with the same wire shape as addRawOutput" {
    var runtime = StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();

    try runtime.addRawOutput(3, "raw-bytes");
    try runtime.addDataOutput(4, "data-bytes");
    try std.testing.expectEqual(@as(usize, 2), runtime.outputs().len);
    try std.testing.expectEqual(@as(i64, 4), runtime.outputs()[1].satoshis);
    try std.testing.expectEqualSlices(u8, "data-bytes", runtime.outputs()[1].continuationScript);
    try std.testing.expectEqual(@as(usize, 0), runtime.outputs()[1].stateScript.len);
}

test "StatefulContext.addDataOutput forwards to the underlying runtime" {
    var runtime = StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();

    const ctx = try StatefulContext.init(&runtime, "preimage");
    ctx.addDataOutput(9, "data-payload");
    try std.testing.expectEqual(@as(usize, 1), ctx.outputs().len);
    try std.testing.expectEqual(@as(i64, 9), ctx.outputs()[0].satoshis);
    try std.testing.expectEqualSlices(u8, "data-payload", ctx.outputs()[0].continuationScript);
}

test "stateful runtime supports explicit current-state and continuation envelopes" {
    var runtime = StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();

    try runtime.setCurrentStateValues(.{ "owner", @as(i64, 25), false });
    try std.testing.expect(runtime.getStateScript().len != 0);

    try runtime.setContinuationEnvelope("code-prefix:", ":code-suffix");
    try runtime.addOutput(1, .{ "bob", @as(i64, 30), @as(i64, 0) });

    const output = runtime.outputs()[0];
    try std.testing.expect(output.stateScript.len != 0);
    try std.testing.expect(std.mem.startsWith(u8, output.continuationScript, "code-prefix:"));
    try std.testing.expect(std.mem.endsWith(u8, output.continuationScript, ":code-suffix"));
    try std.testing.expect(std.mem.indexOf(u8, output.continuationScript, output.stateScript) != null);
    const serialized = try serializeRecordedOutput(std.testing.allocator, output);
    defer std.testing.allocator.free(serialized);
    const hash = try runtime.hashOutputs();
    defer std.testing.allocator.free(hash);
    try std.testing.expectEqualSlices(u8, &bsvz.crypto.hash.hash256(serialized).bytes, hash);
}

test "F-1742: setTxPreimage frees the preimage it replaces" {
    var runtime = StatefulSmartContract.init(std.testing.allocator);
    defer runtime.deinit();
    try runtime.setTxPreimage("first");
    try runtime.setTxPreimage("second"); // the test runner reports a leak
    try std.testing.expectEqualStrings("second", runtime.txPreimage);
    // The new value may be a view of the old one.
    try runtime.setTxPreimage(runtime.txPreimage[0..3]);
    try std.testing.expectEqualStrings("sec", runtime.txPreimage);
}

test "serialize helpers produce explicit deterministic test state bytes" {
    const serialized = try serializeTestStateValues(std.testing.allocator, .{ "bob", @as(i64, -2), true });
    defer std.testing.allocator.free(serialized);

    try std.testing.expect(std.mem.startsWith(u8, serialized, test_state_magic));

    const continuation = try wrapTestContinuationScript(std.testing.allocator, "prefix:", .{ "bob" }, ":suffix");
    defer std.testing.allocator.free(continuation);

    try std.testing.expect(std.mem.startsWith(u8, continuation, "prefix:"));
    try std.testing.expect(std.mem.endsWith(u8, continuation, ":suffix"));
}

test "Sha256Digest aliases Sha256 and serializes through test state helpers" {
    const allocator = std.testing.allocator;

    // Sha256Digest is a byte-string alias for Sha256. Using the alias for a
    // state-field-like value must preserve the wire shape of the raw bytes.
    const digest_bytes = [_]u8{ 0x1a, 0x2b, 0x3c, 0x4d, 0x5e, 0x6f, 0x70, 0x81 } ** 4;
    const digest: Sha256Digest = &digest_bytes;
    try std.testing.expectEqual(@as(usize, 32), digest.len);

    // Round-trip a Sha256Digest as a test state value and confirm the bytes
    // are present in the serialized output (a Sha256Digest is a ByteString at
    // runtime, so serialization is byte-identical).
    const serialized = try serializeTestStateValues(allocator, .{digest});
    defer allocator.free(serialized);
    try std.testing.expect(std.mem.startsWith(u8, serialized, test_state_magic));
    // The raw digest bytes should appear somewhere after the magic prefix.
    try std.testing.expect(std.mem.indexOf(u8, serialized, &digest_bytes) != null);

    // Sha256Digest end-to-end through the stateful runtime: the continuation
    // wrapper should include the digest bytes when passed as a state value.
    const continuation = try wrapTestContinuationScript(allocator, "p:", .{digest}, ":s");
    defer allocator.free(continuation);
    try std.testing.expect(std.mem.startsWith(u8, continuation, "p:"));
    try std.testing.expect(std.mem.endsWith(u8, continuation, ":s"));
    try std.testing.expect(std.mem.indexOf(u8, continuation, &digest_bytes) != null);
}
