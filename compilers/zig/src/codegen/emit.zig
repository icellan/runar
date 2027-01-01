//! Pass 6: Emit — converts Stack IR to hex-encoded Bitcoin Script and artifact JSON.
//!
//! This pass takes the StackProgram (from Pass 5: Stack Lower) and the ANFProgram
//! (for ABI metadata) and produces a complete deployment artifact containing:
//! - Hex-encoded Bitcoin Script with multi-method dispatch table
//! - Human-readable ASM representation
//! - ABI definition (constructor params, method signatures)
//! - Constructor slot positions for parameter injection
//! - State field definitions for stateful contracts

const std = @import("std");
const types = @import("../ir/types.zig");
const ir_json = @import("../ir/json.zig");
const opcodes = @import("opcodes.zig");
const stack_lower = @import("../passes/stack_lower.zig");
const script_code_params = @import("script_code_params.zig");
const sighash_directive = @import("../frontend/sighash_directive.zig");
const stateful_scaffold = @import("../ir/stateful_scaffold.zig");
const Opcode = opcodes.Opcode;

// ============================================================================
// Emit Context — accumulates hex, asm, and metadata during emission
// ============================================================================

/// One fixed-width length field reserved by `verify_code_part_len`, to be
/// filled in once the whole script exists (R-095).
pub const CodePartLenFixup = struct {
    value_byte_offset: usize,
    asm_index: usize,
    delta: i64,
};

/// Number of script opcodes in a raw byte span, a push with its data counting
/// as one. This is the parse every script interpreter does, so it is what the
/// source map's opcode index has to agree with (F-0197). The span may be any
/// bytes: a push whose length or data runs past the end of the span counts as
/// one opcode and takes the rest of it.
fn countOpcodes(bytes: []const u8) u32 {
    var count: u32 = 0;
    var i: u64 = 0;
    while (i < bytes.len) {
        const op = bytes[@intCast(i)];
        i += 1;
        count += 1;
        // OP_PUSHDATA1/2/4: a 1/2/4-byte little-endian length, then the data.
        const len_bytes: u64 = switch (op) {
            0x4c => 1,
            0x4d => 2,
            0x4e => 4,
            else => 0,
        };
        var data_len: u64 = if (op >= 0x01 and op <= 0x4b) op else 0;
        var k: u64 = len_bytes;
        while (k > 0) {
            k -= 1;
            const b: u64 = if (i + k < bytes.len) bytes[@intCast(i + k)] else 0;
            data_len = (data_len << 8) | b;
        }
        i += len_bytes + data_len;
    }
    return count;
}

pub const EmitContext = struct {
    /// Raw script bytes accumulated during emission.
    script_bytes: std.ArrayListUnmanaged(u8) = .empty,
    /// ASM text parts (space-separated opcode names and data representations).
    /// Static string pointers (from toName) and owned allocations are mixed.
    /// Owned allocations are tracked in owned_asm_parts for cleanup.
    asm_parts: std.ArrayListUnmanaged([]const u8) = .empty,
    /// Track which asm_parts indices were heap-allocated so we can free them.
    owned_asm_parts: std.ArrayListUnmanaged([]const u8) = .empty,
    /// Current byte offset into the script (for constructor slot tracking).
    byte_offset: u32 = 0,
    /// Constructor slot positions: (param_index, byte_offset) pairs.
    constructor_slots: std.ArrayListUnmanaged(types.ConstructorSlot) = .empty,
    /// CodeSepIndex placeholder slots: OP_0 placeholders that the SDK replaces
    /// with the adjusted codeSeparatorIndex at deployment time.
    code_sep_index_slots: std.ArrayListUnmanaged(types.CodeSepIndexSlot) = .empty,
    /// Byte offsets of OP_CODESEPARATOR instructions.
    code_separator_indices: std.ArrayListUnmanaged(u32) = .empty,
    /// Byte ranges produced by raw_script ANF nodes (asm({...}) intrinsic).
    /// Each entry records the (offset, length, in_arity, out_arity) span so
    /// the static analyzer can treat the bytes as one opaque stack-effect
    /// step. Empty when no asm() calls were emitted.
    raw_script_spans: std.ArrayListUnmanaged(types.RawScriptSpan) = .empty,
    /// Source map: records which opcode corresponds to which source location.
    source_map: std.ArrayListUnmanaged(types.SourceMapping) = .empty,
    /// Pending source location to record on the next emitted opcode.
    pending_source_loc: ?types.SourceLocation = null,
    /// Current opcode index: script opcodes emitted so far, a push counting as
    /// one and a raw_bytes span as many as it holds.
    opcode_index: u32 = 0,
    /// R-095 — verify_code_part_len length fields awaiting back-patch.
    code_part_len_fixups: std.ArrayListUnmanaged(CodePartLenFixup) = .empty,
    /// N-051 — verify_code_part_len length fields whose value is only known at
    /// deploy time; the SDK overwrites each with the deployed code-part length.
    code_part_len_slots: std.ArrayListUnmanaged(types.CodePartLenSlot) = .empty,
    /// Allocator for all dynamic allocation.
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) EmitContext {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *EmitContext) void {
        self.code_part_len_fixups.deinit(self.allocator);
        self.code_part_len_slots.deinit(self.allocator);
        self.script_bytes.deinit(self.allocator);
        for (self.owned_asm_parts.items) |part| {
            self.allocator.free(part);
        }
        self.owned_asm_parts.deinit(self.allocator);
        self.asm_parts.deinit(self.allocator);
        self.constructor_slots.deinit(self.allocator);
        self.code_sep_index_slots.deinit(self.allocator);
        self.code_separator_indices.deinit(self.allocator);
        self.raw_script_spans.deinit(self.allocator);
        self.source_map.deinit(self.allocator);
    }

    /// Record a source mapping for the current opcode if a source location is pending.
    ///
    /// Column convention: `types.SourceLocation.column` carries the parser's
    /// 1-BASED tokenizer column (parse_zig.zig's Tokenizer starts each line at
    /// col=1) because that is what `file:line:col` diagnostics want. The
    /// source-map schema, however, is **1-based line / 0-based column** — the
    /// same convention the TypeScript reference tier emits (see
    /// docs/compiler-architecture.md and
    /// conformance/source-map/independent-oracle.ts, which indexes
    /// `lineText[column]` directly). Convert here, at the single point where
    /// SourceMapping entries are created, so diagnostics keep their 1-based
    /// columns. Saturating so a synthesized location with column 0 stays 0.
    fn recordSourceMapping(self: *EmitContext) !void {
        if (self.pending_source_loc) |loc| {
            try self.source_map.append(self.allocator, .{
                .opcode_index = self.opcode_index,
                .source_file = loc.file,
                .line = loc.line,
                .column = if (loc.column > 0) loc.column - 1 else 0,
            });
            // N-467: NOT consumed here, as in TS (06-emit.ts): every opcode an
            // instruction emits is mapped; emitMethodBody clears the location
            // after each instruction.
        }
    }

    /// Emit a single opcode byte and its ASM name.
    pub fn emitOpcode(self: *EmitContext, op: Opcode) !void {
        try self.recordSourceMapping();
        try self.script_bytes.append(self.allocator, op.toByte());
        try self.asm_parts.append(self.allocator, opcodes.toName(op));
        self.byte_offset += 1;
        self.opcode_index += 1;
        if (op == .op_codeseparator) {
            try self.code_separator_indices.append(self.allocator, self.byte_offset - 1);
        }
    }

    /// Emit a named opcode string (e.g. "OP_ADD"). Looks up byte value via byName.
    pub fn emitNamedOpcode(self: *EmitContext, name: []const u8) !void {
        const op = opcodes.byName(name) orelse return error.UnknownOpcode;
        try self.emitOpcode(op);
    }

    /// Emit raw bytes (push data) with TS-compatible minimal encoding for single-byte values.
    pub fn emitPushData(self: *EmitContext, data: []const u8) !void {
        if (data.len == 0) {
            try self.emitOpcode(.op_0);
            return;
        }

        if (data.len == 1) {
            const byte = data[0];
            if (byte >= 1 and byte <= 16) {
                try self.emitOpcode(@enumFromInt(@as(u8, 0x50 + byte)));
                return;
            }
            if (byte == 0x81) {
                try self.emitOpcode(.op_1negate);
                return;
            }
        }

        try self.recordSourceMapping();
        const start = self.script_bytes.items.len;
        const pd_writer = opcodes.ArrayListWriter{ .list = &self.script_bytes, .allocator = self.allocator };
        try opcodes.encodePushData(pd_writer, data);
        const bytes_written: u32 = @intCast(self.script_bytes.items.len - start);
        self.byte_offset += bytes_written;
        self.opcode_index += 1;

        // N-152: data pushes are shown as `<hex>` of the VALUE bytes, exactly
        // as the TS emitter spells them (spec/artifact-format.md section 3.6).
        const hex = try opcodes.bytesToHex(self.allocator, data);
        defer self.allocator.free(hex);
        const shown = try std.fmt.allocPrint(self.allocator, "<{s}>", .{hex});
        try self.owned_asm_parts.append(self.allocator, shown);
        try self.asm_parts.append(self.allocator, shown);
    }

    /// Emit a script number with proper encoding and ASM representation.
    pub fn emitScriptNumber(self: *EmitContext, n: i64) !void {
        try self.recordSourceMapping();
        const start = self.script_bytes.items.len;
        const sn_writer = opcodes.ArrayListWriter{ .list = &self.script_bytes, .allocator = self.allocator };
        try opcodes.encodeScriptNumber(sn_writer, n);
        const bytes_written: u32 = @intCast(self.script_bytes.items.len - start);
        self.byte_offset += bytes_written;
        self.opcode_index += 1;

        // ASM representation
        if (n == 0) {
            try self.asm_parts.append(self.allocator, "OP_0");
        } else if (n >= 1 and n <= 16) {
            const name = opcodes.toName(@enumFromInt(@as(u8, @intCast(0x50 + n))));
            try self.asm_parts.append(self.allocator, name);
        } else if (n == -1) {
            try self.asm_parts.append(self.allocator, "OP_1NEGATE");
        } else {
            // N-152: `<hex>` of the script-number VALUE bytes (the push header
            // is the first written byte), as the TS emitter spells it. This
            // used to be the decimal value, which no other tier prints.
            try self.appendValueAsm(start);
        }
    }

    /// Emit a Bitcoin Script number whose magnitude exceeds `i64` range,
    /// given as a decimal-string literal (optional leading `-`, ASCII
    /// digits 0-9, no underscores, no `n` suffix). The bytes are encoded
    /// little-endian sign-magnitude with a length-prefixed push, matching
    /// the reference Go / TS / Python emitters byte-for-byte for the 256-bit
    /// constants exercised by the schnorr-zkp fixture. Callers that hold a
    /// value already known to fit `i64` must use `emitScriptNumber` instead
    /// so the existing small-int OP_N / OP_1NEGATE shortcuts are honoured.
    pub fn emitScriptNumberFromDecimal(self: *EmitContext, decimal: []const u8) !void {
        try self.recordSourceMapping();
        const start = self.script_bytes.items.len;
        const sn_writer = opcodes.ArrayListWriter{ .list = &self.script_bytes, .allocator = self.allocator };
        try opcodes.encodeScriptNumberFromDecimal(self.allocator, sn_writer, decimal);
        const bytes_written: u32 = @intCast(self.script_bytes.items.len - start);
        self.byte_offset += bytes_written;
        self.opcode_index += 1;

        // ASM: `<hex>` of the script-number VALUE bytes, like every other push
        // (the value is oversize by construction; small-int OP_N is unreachable
        // here).
        try self.appendValueAsm(start);
    }

    /// N-152: append the `<hex>` asm for the push that was just written at
    /// `script_bytes[start..]`: the value bytes without the 1-byte push header
    /// (script numbers are always <= 75 bytes here).
    fn appendValueAsm(self: *EmitContext, start: usize) !void {
        const written = self.script_bytes.items[start..];
        const value = if (written.len >= 2) written[1..] else written;
        const hex = try opcodes.bytesToHex(self.allocator, value);
        defer self.allocator.free(hex);
        const shown = try std.fmt.allocPrint(self.allocator, "<{s}>", .{hex});
        try self.owned_asm_parts.append(self.allocator, shown);
        try self.asm_parts.append(self.allocator, shown);
    }

    /// Emit a push bool: true -> OP_TRUE (OP_1), false -> OP_FALSE (OP_0).
    /// Note: delegates to emitOpcode which handles recordSourceMapping + opcode_index.
    pub fn emitPushBool(self: *EmitContext, b: bool) !void {
        if (b) {
            try self.emitOpcode(.op_1);
        } else {
            try self.emitOpcode(.op_0);
        }
        // N-152: same bytes, but the asm column spells a bool push as the TS
        // emitter does (OP_TRUE / OP_FALSE), not as the opcode it lowers to.
        self.asm_parts.items[self.asm_parts.items.len - 1] = if (b) "OP_TRUE" else "OP_FALSE";
    }

    /// Record a constructor slot at the current byte offset.
    pub fn recordConstructorSlot(self: *EmitContext, param_index: u32) !void {
        try self.constructor_slots.append(self.allocator, .{
            .param_index = param_index,
            .byte_offset = self.byte_offset,
        });
    }

    /// Emit an opaque raw_bytes span produced by a raw_script ANF node. The
    /// bytes pass through verbatim — no re-encoding takes place. The ASM
    /// column shows `<raw N bytes>` so the human-readable disassembly is
    /// honest about the opacity. A RawScriptSpan capturing (offset, length,
    /// in_arity, out_arity) is recorded so the static analyzer can treat the
    /// span as one opaque stack-effect step.
    ///
    /// The source map gets one entry for the span, at its first opcode; the
    /// opcode index then moves past every opcode in the span (F-0197).
    pub fn emitRawBytes(self: *EmitContext, bytes: []const u8, in_arity: i32, out_arity: i32) !void {
        if (bytes.len == 0) return;
        const offset = self.byte_offset;
        try self.recordSourceMapping();
        try self.script_bytes.appendSlice(self.allocator, bytes);
        self.byte_offset += @intCast(bytes.len);
        self.opcode_index += countOpcodes(bytes);
        const asm_str = try std.fmt.allocPrint(self.allocator, "<raw {d} bytes>", .{bytes.len});
        try self.owned_asm_parts.append(self.allocator, asm_str);
        try self.asm_parts.append(self.allocator, asm_str);
        try self.raw_script_spans.append(self.allocator, .{
            .offset = offset,
            .length = @intCast(bytes.len),
            .in_arity = in_arity,
            .out_arity = out_arity,
        });
    }

    /// R-095 — resolve every `verify_code_part_len` length field.
    ///
    /// Runs once the whole script has been emitted, because the value each
    /// field carries is the DEPLOYED length of the very script it sits in:
    ///
    ///     deployedCodeLen = emitted template length
    ///                     + growth of the constructor-arg placeholders (delta)
    ///                     + growth of the codeSepIndex placeholders (0)
    ///
    /// Idempotent: it overwrites a fixed-width field in place rather than
    /// splicing, so the script's length never changes.
    ///
    /// The codeSepIndex placeholders contribute nothing because post-R-010 the
    /// separator is always at offset 1, so each bakes as the single opcode
    /// byte OP_1. The guard is not decoration: if the separator ever moves,
    /// the pin's arithmetic goes silently wrong and every honest spend of a
    /// variable-length-state contract becomes unspendable.
    pub fn applyCodePartLenFixups(self: *EmitContext) !void {
        if (self.code_part_len_fixups.items.len == 0) return;
        for (self.code_sep_index_slots.items) |slot| {
            if (slot.code_sep_index != 1) return error.CodeSepIndexNotOne;
        }
        const total: i64 = @intCast(self.script_bytes.items.len);
        for (self.code_part_len_fixups.items) |fixup| {
            const deployed_len = total + fixup.delta;
            if (deployed_len < 0 or deployed_len > 0x7fffffff) return error.CodePartLenOutOfRange;
            const v: u32 = @intCast(deployed_len);
            var i: usize = 0;
            while (i < 4) : (i += 1) {
                self.script_bytes.items[fixup.value_byte_offset + i] =
                    @truncate((v >> @intCast(8 * i)) & 0xff);
            }
            const le = try std.fmt.allocPrint(self.allocator, "<{x:0>2}{x:0>2}{x:0>2}{x:0>2}>", .{
                self.script_bytes.items[fixup.value_byte_offset],
                self.script_bytes.items[fixup.value_byte_offset + 1],
                self.script_bytes.items[fixup.value_byte_offset + 2],
                self.script_bytes.items[fixup.value_byte_offset + 3],
            });
            try self.owned_asm_parts.append(self.allocator, le);
            if (fixup.asm_index < self.asm_parts.items.len) {
                self.asm_parts.items[fixup.asm_index] = le;
            }
        }
    }

    /// Get the final hex-encoded script. Caller owns the returned memory.
    pub fn getHex(self: *EmitContext) ![]u8 {
        try self.applyCodePartLenFixups();
        return opcodes.bytesToHex(self.allocator, self.script_bytes.items);
    }

    /// Get the final ASM text (space-separated). Caller owns the returned memory.
    pub fn getAsm(self: *EmitContext) ![]u8 {
        try self.applyCodePartLenFixups();
        if (self.asm_parts.items.len == 0) {
            return try self.allocator.dupe(u8, "");
        }
        // Calculate total length
        var total_len: usize = 0;
        for (self.asm_parts.items, 0..) |part, i| {
            total_len += part.len;
            if (i < self.asm_parts.items.len - 1) total_len += 1; // space separator
        }
        const result = try self.allocator.alloc(u8, total_len);
        var pos: usize = 0;
        for (self.asm_parts.items, 0..) |part, i| {
            @memcpy(result[pos .. pos + part.len], part);
            pos += part.len;
            if (i < self.asm_parts.items.len - 1) {
                result[pos] = ' ';
                pos += 1;
            }
        }
        return result;
    }
};

// ============================================================================
// StackOp Emission — dispatch on StackOp variant (tree-structured IR)
// ============================================================================

/// Emit a single StackOp (tree-structured, possibly nested) into the context.
pub fn emitStackOp(ctx: *EmitContext, op: types.StackOp) !void {
    switch (op) {
        .push => |pv| switch (pv) {
            .bytes => |data| try ctx.emitPushData(data),
            .integer => |n| try ctx.emitScriptNumber(n),
            .boolean => |b| try ctx.emitPushBool(b),
            .big_int_decimal => |s| try ctx.emitScriptNumberFromDecimal(s),
        },
        .dup => try ctx.emitOpcode(.op_dup),
        .swap => try ctx.emitOpcode(.op_swap),
        .drop => try ctx.emitOpcode(.op_drop),
        .nip => try ctx.emitOpcode(.op_nip),
        .over => try ctx.emitOpcode(.op_over),
        .rot => try ctx.emitOpcode(.op_rot),
        .tuck => try ctx.emitOpcode(.op_tuck),
        .roll => |depth| {
            try ctx.emitScriptNumber(@intCast(depth));
            try ctx.emitOpcode(.op_roll);
        },
        .pick => |depth| {
            try ctx.emitScriptNumber(@intCast(depth));
            try ctx.emitOpcode(.op_pick);
        },
        .opcode => |name| try ctx.emitNamedOpcode(name),
        .@"if" => |if_op| {
            try ctx.emitOpcode(.op_if);
            for (if_op.then) |then_op| {
                try emitStackOp(ctx, then_op);
            }
            if (if_op.@"else") |else_ops| {
                try ctx.emitOpcode(.op_else);
                for (else_ops) |else_op| {
                    try emitStackOp(ctx, else_op);
                }
            }
            try ctx.emitOpcode(.op_endif);
        },
        .placeholder => |ph| {
            // Record the slot position, then emit a zero placeholder that will be patched
            try ctx.recordConstructorSlot(ph.param_index);
            try ctx.emitOpcode(.op_0); // placeholder byte, overwritten at deployment
        },
    }
}

/// Emit a single flat StackInstruction into the context.
pub fn emitStackInstruction(ctx: *EmitContext, inst: types.StackInstruction) !void {
    switch (inst) {
        .op => |opcode| try ctx.emitOpcode(opcode),
        .push_data => |data| try ctx.emitPushData(data),
        .push_int => |n| try ctx.emitScriptNumber(n),
        .push_bool => |b| try ctx.emitPushBool(b),
        .push_big_int_decimal => |s| try ctx.emitScriptNumberFromDecimal(s),
        .push_codesep_index => {
            // Emit an OP_0 placeholder that the SDK will replace with the
            // adjusted codeSeparatorIndex at runtime.
            const code_sep_idx: usize = if (ctx.code_separator_indices.items.len > 0)
                @intCast(ctx.code_separator_indices.items[ctx.code_separator_indices.items.len - 1])
            else
                0;
            const byte_off = ctx.byte_offset;
            try ctx.recordSourceMapping();
            try ctx.script_bytes.append(ctx.allocator, 0x00); // OP_0 placeholder byte
            try ctx.asm_parts.append(ctx.allocator, "OP_0");
            ctx.byte_offset += 1;
            ctx.opcode_index += 1;
            try ctx.code_sep_index_slots.append(ctx.allocator, .{
                .byte_offset = byte_off,
                .code_sep_index = code_sep_idx,
            });
        },
        .verify_code_part_len => |pin| {
            // R-095: pin SIZE(_codePart) against the code part's own deployed
            // byte length.
            //
            //   OP_DUP <04 LL LL LL LL> OP_BIN2NUM OP_NUMEQUAL OP_VERIFY
            //
            // LL LL LL LL is a FIXED-WIDTH little-endian field, not a minimal
            // Script number push: the value being patched IS the length of the
            // script that contains it, so a width that varied with the value
            // would be self-referential. OP_BIN2NUM normalises it back to a
            // minimal Script number so the comparison is numeric.
            //
            // N-051 — the comparison is ALWAYS an equality. It used to degrade
            // to OP_GREATERTHANOREQUAL when a variable-width readonly arg made
            // the deployed length unknown here, and a lower bound lets a
            // spender claim a TRUNCATED `_codePart` that ends at any 0x6a byte
            // inside the baked value, planting attacker-chosen code in the
            // continuation. When the length is not exact at compile time the
            // field is recorded as a `codePartLenSlots` entry and the SDK
            // writes the real deployed code-part length into it at deploy
            // time. The template keeps the compile-time lower bound, so an SDK
            // that does not patch produces a contract whose honest spends fail
            // (funds stuck), never one that accepts a truncated code part.
            try ctx.emitOpcode(.op_dup);
            // +1 skips the single-byte push header the 4-byte data push carries.
            const value_byte_offset: usize = @as(usize, ctx.byte_offset) + 1;
            const asm_index = ctx.asm_parts.items.len;
            try ctx.emitPushData(&[_]u8{ 0, 0, 0, 0 });
            try ctx.emitOpcode(.op_bin2num);
            try ctx.emitOpcode(.op_numequal);
            try ctx.emitOpcode(.op_verify);
            try ctx.code_part_len_fixups.append(ctx.allocator, .{
                .value_byte_offset = value_byte_offset,
                .asm_index = asm_index,
                .delta = pin.delta,
            });
            if (!pin.exact) {
                try ctx.code_part_len_slots.append(ctx.allocator, .{ .byte_offset = value_byte_offset });
            }
        },
        .placeholder => |ph| {
            try ctx.recordConstructorSlot(ph.param_index);
            try ctx.emitOpcode(.op_0);
        },
        .raw_bytes => |rb| {
            // Opaque opcode-byte span from a raw_script ANF node. Written
            // verbatim with no re-encoding; the declared arities are recorded
            // into the artifact's rawScriptSpans so the analyzer can treat
            // the span as one opaque stack-effect step.
            try ctx.emitRawBytes(rb.bytes, rb.in_arity, rb.out_arity);
        },
    }
}

// ============================================================================
// Method Script Emission
// ============================================================================

/// Emit a single method's flat instructions to hex script. Caller owns the returned memory.
pub fn emitMethodScript(allocator: std.mem.Allocator, instructions: []const types.StackInstruction) ![]const u8 {
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    for (instructions) |inst| {
        try emitStackInstruction(&ctx, inst);
    }

    return try ctx.getHex();
}

/// Emit a single method's tree-structured StackOps to hex script. Caller owns the returned memory.
pub fn emitMethodOps(allocator: std.mem.Allocator, ops: []const types.StackOp) ![]const u8 {
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    for (ops) |op| {
        try emitStackOp(&ctx, op);
    }

    return try ctx.getHex();
}

fn emitMethodBody(ctx: *EmitContext, method: types.StackMethod) !void {
    if (method.instructions.len > 0) {
        for (method.instructions, 0..) |inst, i| {
            // Set pending source location from the parallel array (if available).
            // After peephole optimization the array may be shorter or absent.
            if (i < method.instruction_source_locs.len) {
                if (method.instruction_source_locs[i]) |loc| {
                    ctx.pending_source_loc = loc;
                }
            }
            try emitStackInstruction(ctx, inst);
            // N-467: TS emitOps clears the location after every leaf op and
            // after OP_ENDIF, but not after the OP_IF / OP_ELSE of an if-op, so
            // an arm's first op without a location of its own inherits the
            // if's. Stack lowering leaves the arm ops of an if-op and its
            // OP_ELSE / OP_ENDIF without a location, as TS does.
            switch (inst) {
                .op => |o| if (o == .op_if or o == .op_else) continue,
                else => {},
            }
            ctx.pending_source_loc = null;
        }
        ctx.pending_source_loc = null;
        return;
    }

    for (method.ops) |op| {
        try emitStackOp(ctx, op);
    }
}

// ============================================================================
// Multi-Method Dispatch Table
// ============================================================================

/// R-010 / CL-BUG-091: a contract that authenticates a `_codePart` witness gets
/// ONE OP_CODESEPARATOR, and it goes at offset 1 of the locking script, behind a
/// single OP_NOP.
///
/// The separator used to be emitted per method, at the method's entry, which
/// kept the preimage small but hid the dispatch preamble and every preceding
/// method body from scriptCode — and those hidden bytes are exactly the ones
/// the spender-supplied `_codePart` witness claims to reproduce. With the
/// separator near the front, scriptCode == lockingScript[2:], so the script
/// can pin `_codePart` byte for byte (see emitCodePartAuthentication in
/// stack_lower.zig).
///
/// The gate is `_codePart`, NOT "the method verifies a preimage". A contract
/// that calls checkPreimage but never touches `_codePart` — a stateless
/// covenant such as examples/ts/covenant-vault — has no witness to
/// authenticate, so widening its scriptCode buys nothing. It also costs: the
/// hoisted separator lands ahead of the user's own `checkSig`, so the node
/// computes that signature's sighash over `script[2:]` while
/// `packages/runar-sdk` signs a stateless contract over the FULL locking
/// script, and the spend dies with "OP_CHECKSIGVERIFY requires that a valid
/// signature is provided". Such contracts keep the pre-R-010 layout (a
/// separator at the method's entry, emitted by lowerCheckPreimage).
///
/// Offset 1, not 0: implementations that store "index of the last executed
/// OP_CODESEPARATOR" in a zero-initialised field cannot tell "separator at
/// offset 0" from "no separator seen" and fall back to the whole script. The
/// BSV go-sdk interpreter does exactly this (thread.subScript:
/// `if t.lastCodeSep > 0 { skip = t.lastCodeSep + 1 }`), while Bitcoin Core's
/// pbegincodehash is a true position. Offset 1 keeps every implementation on
/// the same side of that guard, and costs one byte.
fn emitCodeSeparatorPrologue(ctx: *EmitContext, methods: []const types.StackMethod) !void {
    var needs_code_sep = false;
    for (methods) |m| {
        if (m.needs_code_separator) {
            needs_code_sep = true;
            break;
        }
    }
    if (!needs_code_sep) return;
    try ctx.emitOpcode(.op_nop);
    try ctx.emitOpcode(.op_codeseparator);
}

/// Emit dispatch table with source map support (looks up source locs from ANF methods).
///
/// Mirrors the TS reference compiler's emitMethodDispatch
/// (packages/runar-compiler/src/passes/06-emit.ts).
///
/// Pattern (N >= 2 public methods):
///   OP_DUP <0> OP_NUMEQUAL OP_IF OP_DROP <body0> OP_ELSE
///     OP_DUP <1> OP_NUMEQUAL OP_IF OP_DROP <body1> OP_ELSE
///       ...
///       <N-1> OP_NUMEQUALVERIFY <bodyN-1>
///     OP_ENDIF
///   OP_ENDIF (×(N-1) total ENDIFs)
fn emitDispatchTableWithSourceMap(ctx: *EmitContext, methods: []const types.StackMethod, anf_methods: []const types.ANFMethod) !void {
    // N-368: the method-entry opcodes are compiler-synthesized glue; like the
    // TS reference (06-emit.ts maps only ops that carry their own sourceLoc),
    // they stay unmapped. Per-instruction locs from stack lowering are the only
    // source of mappings, so the ANF methods are not consulted here.
    _ = anf_methods;
    if (methods.len == 0) return;

    try emitCodeSeparatorPrologue(ctx, methods);

    if (methods.len == 1) {
        try emitMethodBody(ctx, methods[0]);
        return;
    }

    for (methods, 0..) |method, i| {
        const is_last = i == methods.len - 1;
        if (!is_last) {
            try ctx.emitOpcode(.op_dup);
            try ctx.emitScriptNumber(@intCast(i));
            try ctx.emitOpcode(.op_numequal);
            try ctx.emitOpcode(.op_if);
            try ctx.emitOpcode(.op_drop);
        } else {
            try ctx.emitScriptNumber(@intCast(i));
            try ctx.emitOpcode(.op_numequalverify);
        }
        try emitMethodBody(ctx, method);
        if (!is_last) {
            try ctx.emitOpcode(.op_else);
        }
    }

    // Close all the nested OP_IF / OP_ELSE blocks (one OP_ENDIF per non-last method).
    var closes: usize = methods.len - 1;
    while (closes > 0) : (closes -= 1) {
        try ctx.emitOpcode(.op_endif);
    }
}

/// Emit the dispatch table for a multi-method contract.
/// Pattern: see `emitDispatchTableWithSourceMap`.
pub fn emitDispatchTable(ctx: *EmitContext, methods: []const types.StackMethod) !void {
    if (methods.len == 0) return;

    try emitCodeSeparatorPrologue(ctx, methods);

    if (methods.len == 1) {
        // Single method: no dispatch needed, just emit the body
        try emitMethodBody(ctx, methods[0]);
        return;
    }

    for (methods, 0..) |method, i| {
        const is_last = i == methods.len - 1;
        if (!is_last) {
            try ctx.emitOpcode(.op_dup);
            try ctx.emitScriptNumber(@intCast(i));
            try ctx.emitOpcode(.op_numequal);
            try ctx.emitOpcode(.op_if);
            try ctx.emitOpcode(.op_drop); // consume the method index
        } else {
            try ctx.emitScriptNumber(@intCast(i));
            try ctx.emitOpcode(.op_numequalverify);
        }

        // Emit method body
        try emitMethodBody(ctx, method);

        if (!is_last) {
            try ctx.emitOpcode(.op_else);
        }
    }

    // Close all the nested OP_IF / OP_ELSE blocks.
    var closes: usize = methods.len - 1;
    while (closes > 0) : (closes -= 1) {
        try ctx.emitOpcode(.op_endif);
    }
}

// ============================================================================
// Artifact JSON Emission
// ============================================================================

/// Write a JSON string value, escaping special characters.
fn writeJsonString(writer: anytype, s: []const u8) !void {
    try writer.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try writer.writeAll("\\\""),
            '\\' => try writer.writeAll("\\\\"),
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            0x08 => try writer.writeAll("\\b"),
            0x0C => try writer.writeAll("\\f"),
            else => {
                if (c < 0x20) {
                    try writer.print("\\u{x:0>4}", .{c});
                } else {
                    try writer.writeByte(c);
                }
            },
        }
    }
    try writer.writeByte('"');
}

/// Length of an RFC 3339 UTC second-resolution timestamp, `2023-11-14T22:13:20Z`.
pub const BUILD_TIMESTAMP_LEN = 20;

/// N-152: format `secs` (Unix seconds) as the artifact's `buildTimestamp`, the
/// same spelling the Go tier writes (`time.RFC3339` in UTC).
pub fn formatBuildTimestamp(buf: *[BUILD_TIMESTAMP_LEN]u8, secs: u64) []const u8 {
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const year_day = es.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const ds = es.getDaySeconds();
    return std.fmt.bufPrint(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        year_day.year,
        @intFromEnum(month_day.month),
        @as(u32, month_day.day_index) + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch unreachable;
}

/// Produce the full artifact JSON from a StackProgram and ANFProgram.
/// Returns a JSON string. Caller owns the returned memory.
///
/// The artifact carries no `buildTimestamp`: this entry point has no clock.
/// The CLI stamps through `emitArtifactStamped`.
pub fn emitArtifact(
    allocator: std.mem.Allocator,
    stack_program: types.StackProgram,
    anf_program: types.ANFProgram,
) ![]const u8 {
    return emitArtifactStamped(allocator, stack_program, anf_program, null, true);
}

/// As `emitArtifact`, writing `build_timestamp` (an ISO 8601 string) into the
/// artifact's `buildTimestamp` field when it is non-null (N-152). The
/// `sourceMap` key is omitted when `include_source_map` is false (N-445,
/// the CLI's `--no-source-map`).
pub fn emitArtifactStamped(
    allocator: std.mem.Allocator,
    stack_program: types.StackProgram,
    anf_program: types.ANFProgram,
    build_timestamp: ?[]const u8,
    include_source_map: bool,
) ![]const u8 {
    // Emit script with dispatch table
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    // Emit multi-method dispatch with source map support.
    // Pass ANF methods so we can look up source locations per-method.
    try emitDispatchTableWithSourceMap(&ctx, stack_program.methods, anf_program.methods);

    const script_hex = try ctx.getHex();
    defer allocator.free(script_hex);

    const asm_text = try ctx.getAsm();
    defer allocator.free(asm_text);

    // Build JSON output
    var json_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer json_buf.deinit(allocator);
    const w = opcodes.ArrayListWriter{ .list = &json_buf, .allocator = allocator };

    try w.writeAll("{");

    // version
    try w.writeAll("\"version\":\"runar-v1.0.0-rc.1\",");

    // compilerVersion
    try w.writeAll("\"compilerVersion\":\"1.0.0-rc.1-zig\",");

    // contractName
    try w.writeAll("\"contractName\":");
    try writeJsonString(w, stack_program.contract_name);
    try w.writeByte(',');

    // parentClass — authoritative stateful signal for the issue-#42/#44
    // terminal sighash subscript trim (a StatefulSmartContract with zero
    // mutable fields still needs the trim). Sourced from the ANF program, which
    // carries it on the wire (F-038); omitted when an IR input does not.
    if (anf_program.parent_class) |pc| {
        try w.writeAll("\"parentClass\":");
        try writeJsonString(w, pc.toTsString());
        try w.writeByte(',');
    }

    // N-139: statefulness follows parentClass (the TS reference rule for
    // isTerminal and anf), so a StatefulSmartContract with zero mutable fields
    // keeps both. An IR input without parentClass falls back to "has a
    // mutable property" (the loader requires parentClass for any of those).
    const is_stateful = if (anf_program.parent_class) |pc|
        pc == .stateful_smart_contract
    else blk: {
        for (anf_program.properties) |prop| {
            if (!prop.readonly) break :blk true;
        }
        break :blk false;
    };

    // abi
    try w.writeAll("\"abi\":{");

    // abi.constructor — F-0209: the properties without an initial value, in
    // declaration order, which is what `constructorSlots[].paramIndex` and
    // `stateFields[].ctorParamIndex` count. The IR's `constructor` method is
    // not a source for it: no IR rule ties its params to the properties, so a
    // reordered, short or missing one published an ABI that put deploy
    // arguments into the wrong slots.
    const ctor_params = try constructorParams(allocator, anf_program.properties);
    defer allocator.free(ctor_params);
    try w.writeAll("\"constructor\":{\"params\":[");
    for (ctor_params, 0..) |param, i| {
        if (i > 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try writeJsonString(w, param.name);
        try w.writeAll(",\"type\":");
        try writeJsonString(w, param.type_name);
        try w.writeByte('}');
    }
    try w.writeAll("]},");

    // abi.methods — only non-constructor methods
    try w.writeAll("\"methods\":[");
    {
        var first = true;
        for (anf_program.methods) |method| {
            if (std.mem.eql(u8, method.name, "constructor")) continue;
            if (!first) try w.writeByte(',');
            first = false;
            try w.writeAll("{\"name\":");
            try writeJsonString(w, method.name);
            try w.writeAll(",\"params\":[");
            for (method.params, 0..) |param, j| {
                if (j > 0) try w.writeByte(',');
                try w.writeAll("{\"name\":");
                // N-360: a reassigned property-named public param is bound in
                // the ANF under its `<name>@local` slot; the ABI keeps the
                // source name the caller passes.
                const abi_name = if (method.is_public and std.mem.endsWith(u8, param.name, "@local"))
                    param.name[0 .. param.name.len - "@local".len]
                else
                    param.name;
                try writeJsonString(w, abi_name);
                try w.writeAll(",\"type\":");
                try writeJsonString(w, param.type_name);
                try w.writeByte('}');
            }
            try w.writeAll("],\"isPublic\":");
            try w.writeAll(if (method.is_public) "true" else "false");
            // Stateful public methods without a _changePKH param are terminal
            // (they build no state continuation output) — except under a
            // SIGHASH_SINGLE base, where a continuing method takes no change
            // params either (N-038), so the continuation is read off the body.
            if (is_stateful and method.is_public) {
                var has_change = false;
                for (method.params) |param| {
                    if (std.mem.eql(u8, param.name, "_changePKH")) {
                        has_change = true;
                        break;
                    }
                }
                if (!has_change and !stateful_scaffold.includesChange(true, method.sighash_type)) {
                    has_change = stateful_scaffold.hasContinuation(allocator, anf_program.methods, stack_lower.methodBindings(method)) catch return error.OutOfMemory;
                }
                if (!has_change) try w.writeAll(",\"isTerminal\":true");
            }
            // usesCodePart: unlocking script is prefixed with _codePart (#100).
            if (stack_lower.methodUsesCodePartFull(stack_lower.methodBindings(method), anf_program.properties, anf_program.methods)) {
                try w.writeAll(",\"usesCodePart\":true");
            }
            // Issue #123: carry a non-default @sighash mode into the ABI so the
            // SDK builds the BIP-143 preimage under the same flags the covenant
            // expects. Omitted for the default (0x41) so existing artifacts are
            // byte-identical.
            if (method.is_public) {
                if (method.sighash_type) |st| {
                    if (st != sighash_directive.SIGHASH_DEFAULT) try w.print(",\"sigHashType\":{d}", .{st});
                }
            }
            // F-0901: only a transaction with nVersion > 1 can satisfy the `all`
            // construction, so the SDK builds version 2 for this method.
            if (method.is_public and usesAllVariant(anf_program, stack_lower.methodBindings(method))) {
                try w.writeAll(",\"bindingVariant\":\"all\"");
            }
            try w.writeByte('}');
        }
    }
    try w.writeAll("]},");

    // script
    try w.writeAll("\"script\":");
    try writeJsonString(w, script_hex);

    // asm
    try w.writeAll(",\"asm\":");
    try writeJsonString(w, asm_text);

    // buildTimestamp — N-152: required by the artifact schema; the caller owns
    // the clock (and SOURCE_DATE_EPOCH), this writer only places the value.
    if (build_timestamp) |ts| {
        try w.writeAll(",\"buildTimestamp\":");
        try writeJsonString(w, ts);
    }

    // constructorSlots — N-147: omitted when empty, matching the TS
    // assembler (`if (options?.constructorSlots && options.constructorSlots.length > 0)`).
    // Used to always write `"constructorSlots":[]` for contracts with no
    // constructor-arg placeholders (e.g. a zero-arg stateful contract).
    if (ctx.constructor_slots.items.len > 0) {
        try w.writeAll(",\"constructorSlots\":[");
        for (ctx.constructor_slots.items, 0..) |slot, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("{{\"paramIndex\":{d},\"byteOffset\":{d}}}", .{ slot.param_index, slot.byte_offset });
        }
        try w.writeAll("]");
    }

    // codeSepIndexSlots — OP_0 placeholders for codeSeparatorIndex values
    if (ctx.code_sep_index_slots.items.len > 0) {
        try w.writeAll(",\"codeSepIndexSlots\":[");
        for (ctx.code_sep_index_slots.items, 0..) |slot, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("{{\"byteOffset\":{d},\"codeSepIndex\":{d}}}", .{ slot.byte_offset, slot.code_sep_index });
        }
        try w.writeAll("]");
    }

    // codePartLenSlots — N-051 deploy-time `verify_code_part_len` length
    // fields (omitted when every pin is exact at compile time).
    if (ctx.code_part_len_slots.items.len > 0) {
        try w.writeAll(",\"codePartLenSlots\":[");
        for (ctx.code_part_len_slots.items, 0..) |slot, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("{{\"byteOffset\":{d}}}", .{slot.byte_offset});
        }
        try w.writeAll("]");
    }

    // stateFields — mutable (non-readonly) properties, with synthetic
    // FixedArray runs re-grouped into a single logical entry via the
    // iterative marker-driven regrouper (mirrors the TS assembler). N-147:
    // omitted entirely when there are no mutable properties, matching TS
    // (`if (stateFields.length > 0) artifact.stateFields = stateFields;`) —
    // used to always write `"stateFields":[]` for stateless contracts.
    {
        const regrouped = try regroupStateFields(allocator, anf_program.properties);
        defer freeRegroupedEntries(allocator, regrouped);
        if (regrouped.len > 0) {
            try w.writeAll(",\"stateFields\":[");
            for (regrouped, 0..) |entry, i| {
                if (i > 0) try w.writeByte(',');
                try w.writeAll("{\"name\":");
                try writeJsonString(w, entry.name);
                try w.writeAll(",\"type\":");
                try writeJsonString(w, entry.type_str);
                try w.print(",\"index\":{d}", .{entry.index});
                // F-0182: the constructor-argument position, i.e. the count of
                // deploy-time properties (no initial value) declared before
                // this field. Emitted exactly when the field's property has no
                // initial value; `index` counts initialized properties too.
                if (entry.initial_value == null and anf_program.properties[entry.index].initial_value == null) {
                    try w.print(",\"ctorParamIndex\":{d}", .{ctorParamIndexOf(anf_program.properties, entry.index)});
                }
                if (entry.initial_value) |iv| {
                    try w.writeAll(",\"initialValue\":");
                    try emitConstValueJson(w, iv);
                }
                if (entry.fixed_array) |fa| {
                    try w.writeAll(",\"fixedArray\":{\"elementType\":");
                    try writeJsonString(w, fa.element_type);
                    try w.print(",\"length\":{d},\"syntheticNames\":[", .{fa.length});
                    for (fa.synthetic_names, 0..) |sn, j| {
                        if (j > 0) try w.writeByte(',');
                        try writeJsonString(w, sn);
                    }
                    try w.writeAll("]}");
                }
                try w.writeByte('}');
            }
            try w.writeAll("]");
        }
    }

    // codeSeparatorIndex / codeSeparatorIndices — byte offset(s) of
    // OP_CODESEPARATOR. N-147: omitted together when no OP_CODESEPARATOR was
    // emitted, matching TS (`codeSeparatorIndex` stays `undefined` unless
    // `OP_CODESEPARATOR` was emitted) — used to default `codeSeparatorIndex`
    // to 0 for stateless contracts instead of omitting the key.
    if (ctx.code_separator_indices.items.len > 0) {
        try w.print(",\"codeSeparatorIndex\":{d}", .{ctx.code_separator_indices.items[0]});
        try w.writeAll(",\"codeSeparatorIndices\":[");
        for (ctx.code_separator_indices.items, 0..) |idx, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("{d}", .{idx});
        }
        try w.writeAll("]");
    }

    // rawScriptSpans — N-151: asm() raw-bytes spans for the analyzer,
    // omitted when empty (matches the TS assembler).
    if (ctx.raw_script_spans.items.len > 0) {
        try w.writeAll(",\"rawScriptSpans\":[");
        for (ctx.raw_script_spans.items, 0..) |span, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("{{\"offset\":{d},\"length\":{d},\"inArity\":{d},\"outArity\":{d}}}", .{ span.offset, span.length, span.in_arity, span.out_arity });
        }
        try w.writeAll("]");
    }

    // pqPubKeyParams — PQ-F1: constructor params passed directly as a
    // post-quantum verifier's public key, omitted when empty (matches TS).
    {
        const pq = try pqPubKeyParams(allocator, anf_program, ctor_params);
        defer allocator.free(pq);
        if (pq.len > 0) {
            try w.writeAll(",\"pqPubKeyParams\":[");
            for (pq, 0..) |e, i| {
                if (i > 0) try w.writeByte(',');
                try w.print("{{\"index\":{d},\"name\":", .{e.index});
                try writeJsonString(w, e.name);
                try w.writeAll(",\"scheme\":");
                try writeJsonString(w, e.scheme);
                try w.print(",\"length\":{d}}}", .{e.length});
            }
            try w.writeAll("]");
        }
    }

    // scriptCodeParams — F-0204: which part of the locking script each Sig /
    // SigHashPreimage param is checked against, omitted when empty.
    {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const script_code = try script_code_params.scriptCodeParams(arena.allocator(), anf_program, ctx.code_separator_indices.items.len);
        if (script_code.params.len > 0) {
            try w.writeAll(",\"scriptCodeParams\":[");
            for (script_code.params, 0..) |e, i| {
                if (i > 0) try w.writeByte(',');
                try w.writeAll("{\"method\":");
                try writeJsonString(w, e.method);
                try w.writeAll(",\"param\":");
                try writeJsonString(w, e.param);
                try w.print(",\"separator\":{d}}}", .{e.separator});
            }
            try w.writeAll("]");
        }
        // scriptCodePaths: which Sig params one path checks together.
        if (script_code.paths.len > 0) {
            try w.writeAll(",\"scriptCodePaths\":[");
            for (script_code.paths, 0..) |e, i| {
                if (i > 0) try w.writeByte(',');
                try w.writeAll("{\"method\":");
                try writeJsonString(w, e.method);
                try w.writeAll(",\"params\":[");
                for (e.params, 0..) |p, k| {
                    if (k > 0) try w.writeByte(',');
                    try writeJsonString(w, p);
                }
                try w.writeAll("]}");
            }
            try w.writeAll("]");
        }
    }

    // sourceMap — opcode-to-source-location mappings.
    // Wrapped in {"mappings":[...]} to match the canonical schema declared
    // in packages/runar-ir-schema/src/schemas/artifact.schema.json#SourceMap.
    if (include_source_map and ctx.source_map.items.len > 0) {
        try w.writeAll(",\"sourceMap\":{\"mappings\":[");
        for (ctx.source_map.items, 0..) |mapping, i| {
            if (i > 0) try w.writeByte(',');
            try w.writeAll("{\"opcodeIndex\":");
            try w.print("{d}", .{mapping.opcode_index});
            try w.writeAll(",\"sourceFile\":");
            try writeJsonString(w, mapping.source_file);
            try w.writeAll(",\"line\":");
            try w.print("{d}", .{mapping.line});
            try w.writeAll(",\"column\":");
            try w.print("{d}", .{mapping.column});
            try w.writeByte('}');
        }
        try w.writeAll("]}");
    }

    // anf — full ANF IR for SDK auto-state computation (stateful only)
    if (is_stateful) {
        try w.writeAll(",\"anf\":");
        try emitANFProgramJson(w, anf_program);
    }

    try w.writeByte('}');

    return try json_buf.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// PQ-F1: pqPubKeyParams
// ---------------------------------------------------------------------------

/// One `pqPubKeyParams` entry: constructor param `index` named `name` is the
/// public key of the `scheme` verifier, which needs exactly `length` bytes.
pub const PqPubKeyParam = struct { index: usize, name: []const u8, scheme: []const u8, length: usize };

/// Public-key length each post-quantum verifier's compiled script splits its
/// pk operand into: WOTS+ pubSeed(32)||pkRoot(32), SLH-DSA PK.seed(n)||PK.root(n).
fn pqPubKeyBytes(func: []const u8) ?usize {
    const table = [_]struct { f: []const u8, n: usize }{
        .{ .f = "verifyWOTS", .n = 64 },
        .{ .f = "verifyWOTSPlus", .n = 104 },
        .{ .f = "verifySLHDSA_SHA2_128s", .n = 32 },
        .{ .f = "verifySLHDSA_SHA2_128f", .n = 32 },
        .{ .f = "verifySLHDSA_SHA2_192s", .n = 48 },
        .{ .f = "verifySLHDSA_SHA2_192f", .n = 48 },
        .{ .f = "verifySLHDSA_SHA2_256s", .n = 64 },
        .{ .f = "verifySLHDSA_SHA2_256f", .n = 64 },
    };
    for (table) |e| if (std.mem.eql(u8, e.f, func)) return e.n;
    return null;
}

const PqWalk = struct {
    allocator: std.mem.Allocator,
    ctor: []const types.ANFProperty,
    prop_of: std.StringHashMapUnmanaged([]const u8) = .empty,
    out: *std.ArrayListUnmanaged(PqPubKeyParam),

    fn walk(self: *PqWalk, bindings: []const types.ANFBinding) error{OutOfMemory}!void {
        for (bindings) |b| {
            switch (b.value) {
                .load_prop => |lp| try self.prop_of.put(self.allocator, b.name, lp.name),
                .load_const => |lc| switch (lc.value) {
                    .string => |sv| if (std.mem.startsWith(u8, sv, "@ref:")) {
                        if (self.prop_of.get(sv["@ref:".len..])) |target| try self.prop_of.put(self.allocator, b.name, target);
                    },
                    else => {},
                },
                .call => |c| if (pqPubKeyBytes(c.func)) |len| {
                    if (c.args.len > 2) if (self.prop_of.get(c.args[2])) |prop| {
                        const idx: ?usize = for (self.ctor, 0..) |p, i| {
                            if (std.mem.eql(u8, p.name, prop)) break i;
                        } else null;
                        if (idx) |index| {
                            const dup = for (self.out.items) |e| {
                                if (std.mem.eql(u8, e.name, prop) and std.mem.eql(u8, e.scheme, c.func)) break true;
                            } else false;
                            if (!dup) try self.out.append(self.allocator, .{ .index = index, .name = prop, .scheme = c.func, .length = len });
                        }
                    };
                },
                .@"if" => |iff| {
                    try self.walk(iff.then);
                    try self.walk(iff.@"else");
                },
                .loop => |lp| try self.walk(lp.body),
                else => {},
            }
        }
    }
};

fn pqLessThan(_: void, a: PqPubKeyParam, b: PqPubKeyParam) bool {
    if (a.index != b.index) return a.index < b.index;
    return std.mem.order(u8, a.scheme, b.scheme) == .lt;
}

/// PQ-F1: `pqPubKeyParams` from the final ANF, exactly as the TS reference
/// (packages/runar-ir-schema/src/pq-pubkey.ts): every method, nested if / loop
/// bodies, `@ref:` aliases, pk = the verifier call's third arg; kept to
/// constructor params, deduplicated on (name, scheme), sorted by (index,
/// scheme). Caller frees the returned slice (names borrow from the program).
pub fn pqPubKeyParams(
    allocator: std.mem.Allocator,
    anf_program: types.ANFProgram,
    ctor: []const types.ANFProperty,
) ![]PqPubKeyParam {
    var out: std.ArrayListUnmanaged(PqPubKeyParam) = .empty;
    errdefer out.deinit(allocator);
    for (anf_program.methods) |method| {
        var wk = PqWalk{ .allocator = allocator, .ctor = ctor, .out = &out };
        defer wk.prop_of.deinit(allocator);
        try wk.walk(stack_lower.methodBindings(method));
    }
    std.mem.sort(PqPubKeyParam, out.items, {}, pqLessThan);
    return try out.toOwnedSlice(allocator);
}

// ---------------------------------------------------------------------------
// ANF IR JSON serialization (for inclusion in artifact)
// ---------------------------------------------------------------------------

/// Whether a check_preimage in `body`, or in a private helper it calls, has the
/// `@bindingVariant all` construction (F-0901). The validator rejects recursion.
fn usesAllVariant(program: types.ANFProgram, body: []const types.ANFBinding) bool {
    for (body) |b| {
        switch (b.value) {
            .check_preimage => |cp| if (cp.binding_variant_all) return true,
            .@"if" => |iff| if (usesAllVariant(program, iff.then) or usesAllVariant(program, iff.@"else")) return true,
            .loop => |lp| if (usesAllVariant(program, lp.body)) return true,
            .method_call => |mc| for (program.methods) |h| {
                if (!h.is_public and std.mem.eql(u8, h.name, mc.method) and
                    usesAllVariant(program, stack_lower.methodBindings(h))) return true;
            },
            else => {},
        }
    }
    return false;
}

/// The `anf` of an artifact, which the SDK interpreters replay. F-0207: it
/// carries every field `ir/json.zig` writes for --emit-ir, by the same omit
/// rules, plus source locations. `tests/f0207_artifact_anf.zig` compares them.
fn emitANFProgramJson(w: anytype, program: types.ANFProgram) !void {
    try w.writeAll("{\"contractName\":");
    try writeJsonString(w, program.contract_name);
    if (program.parent_class) |pc| {
        try w.writeAll(",\"parentClass\":");
        try writeJsonString(w, pc.toTsString());
    }

    // properties
    try w.writeAll(",\"properties\":[");
    for (program.properties, 0..) |prop, i| {
        if (i > 0) try w.writeByte(',');
        try w.writeAll("{\"name\":");
        try writeJsonString(w, prop.name);
        try w.writeAll(",\"type\":");
        try writeJsonString(w, prop.type_name);
        try w.writeAll(",\"readonly\":");
        try w.writeAll(if (prop.readonly) "true" else "false");
        if (prop.initial_value) |iv| {
            try w.writeAll(",\"initialValue\":");
            try emitConstValueJson(w, iv);
        }
        if (prop.synthetic_array_chain) |chain| {
            try w.writeAll(",\"syntheticArrayChain\":[");
            for (chain, 0..) |level, j| {
                if (j > 0) try w.writeByte(',');
                try w.writeAll("{\"base\":");
                try writeJsonString(w, level.base);
                try w.print(",\"index\":{d},\"length\":{d}}}", .{ level.index, level.length });
            }
            try w.writeByte(']');
        }
        try w.writeByte('}');
    }
    try w.writeAll("]");

    // methods (including constructor as a non-public method named "constructor")
    try w.writeAll(",\"methods\":[");
    {
        var first = true;
        // Emit constructor as a method
        if (program.constructor.params.len > 0 or program.constructor.assertions.len > 0) {
            try w.writeAll("{\"name\":\"constructor\",\"params\":[");
            for (program.constructor.params, 0..) |param, j| {
                if (j > 0) try w.writeByte(',');
                try w.writeAll("{\"name\":");
                try writeJsonString(w, param.name);
                try w.writeAll(",\"type\":");
                try writeJsonString(w, param.type_name);
                try w.writeByte('}');
            }
            try w.writeAll("],\"body\":[");
            for (program.constructor.assertions, 0..) |binding, j| {
                if (j > 0) try w.writeByte(',');
                try emitANFBindingJson(w, binding);
            }
            try w.writeAll("],\"isPublic\":false}");
            first = false;
        }

        // Emit regular methods
        for (program.methods) |method| {
            if (!first) try w.writeByte(',');
            first = false;
            try w.writeAll("{\"name\":");
            try writeJsonString(w, method.name);
            try w.writeAll(",\"params\":[");
            for (method.params, 0..) |param, j| {
                if (j > 0) try w.writeByte(',');
                try w.writeAll("{\"name\":");
                try writeJsonString(w, param.name);
                try w.writeAll(",\"type\":");
                try writeJsonString(w, param.type_name);
                try w.writeByte('}');
            }
            try w.writeAll("],\"body\":[");
            // Use .body if available (populated by ANF lower), fallback to .bindings
            const body = if (method.body.len > 0) method.body else method.bindings;
            for (body, 0..) |binding, j| {
                if (j > 0) try w.writeByte(',');
                try emitANFBindingJson(w, binding);
            }
            try w.writeAll("],\"isPublic\":");
            try w.writeAll(if (method.is_public) "true" else "false");
            if (method.sighash_type) |st| {
                if (st != sighash_directive.SIGHASH_DEFAULT) try w.print(",\"sigHashType\":{d}", .{st});
            }
            try w.writeByte('}');
        }
    }
    try w.writeAll("]");

    try w.writeByte('}');
}

fn emitNameArrayJson(w: anytype, names: []const []const u8) !void {
    try w.writeByte('[');
    for (names, 0..) |name, i| {
        if (i > 0) try w.writeByte(',');
        try writeJsonString(w, name);
    }
    try w.writeByte(']');
}

fn emitANFBindingJson(w: anytype, binding: types.ANFBinding) error{OutOfMemory}!void {
    try w.writeAll("{\"name\":");
    try writeJsonString(w, binding.name);
    try w.writeAll(",\"value\":");
    try emitANFValueJson(w, binding.value);
    if (binding.source_loc) |loc| {
        try w.writeAll(",\"sourceLoc\":{\"file\":");
        try writeJsonString(w, loc.file);
        // N-475: SourceLocation.column is the parser's 1-based column; the
        // artifact (like the source map, see recordSourceMapping) is 0-based.
        try w.print(",\"line\":{d},\"column\":{d}}}", .{ loc.line, if (loc.column > 0) loc.column - 1 else 0 });
    }
    try w.writeByte('}');
}

fn emitANFValueJson(w: anytype, value: types.ANFValue) error{OutOfMemory}!void {
    switch (value) {
        .load_param => |lp| {
            try w.writeAll("{\"kind\":\"load_param\",\"name\":");
            try writeJsonString(w, lp.name);
            try w.writeByte('}');
        },
        .load_prop => |lp| {
            try w.writeAll("{\"kind\":\"load_prop\",\"name\":");
            try writeJsonString(w, lp.name);
            try w.writeByte('}');
        },
        .load_const => |lc| {
            try w.writeAll("{\"kind\":\"load_const\",\"value\":");
            try emitConstValueJson(w, lc.value);
            try w.writeByte('}');
        },
        .bin_op => |bo| {
            try w.writeAll("{\"kind\":\"bin_op\",\"op\":");
            try writeJsonString(w, bo.op);
            try w.writeAll(",\"left\":");
            try writeJsonString(w, bo.left);
            try w.writeAll(",\"right\":");
            try writeJsonString(w, bo.right);
            if (bo.result_type) |rt| {
                try w.writeAll(",\"result_type\":");
                try writeJsonString(w, rt);
            }
            try w.writeByte('}');
        },
        .unary_op => |uo| {
            try w.writeAll("{\"kind\":\"unary_op\",\"op\":");
            try writeJsonString(w, uo.op);
            try w.writeAll(",\"operand\":");
            try writeJsonString(w, uo.operand);
            if (uo.result_type) |rt| {
                try w.writeAll(",\"result_type\":");
                try writeJsonString(w, rt);
            }
            try w.writeByte('}');
        },
        .call => |c| {
            try w.writeAll("{\"kind\":\"call\",\"func\":");
            try writeJsonString(w, c.func);
            try w.writeAll(",\"args\":[");
            for (c.args, 0..) |arg, j| {
                if (j > 0) try w.writeByte(',');
                try writeJsonString(w, arg);
            }
            try w.writeAll("]}");
        },
        .method_call => |mc| {
            try w.writeAll("{\"kind\":\"method_call\",\"object\":");
            try writeJsonString(w, mc.object);
            try w.writeAll(",\"method\":");
            try writeJsonString(w, mc.method);
            try w.writeAll(",\"args\":[");
            for (mc.args, 0..) |arg, j| {
                if (j > 0) try w.writeByte(',');
                try writeJsonString(w, arg);
            }
            try w.writeAll("]}");
        },
        .@"if" => |ifn| {
            try w.writeAll("{\"kind\":\"if\",\"cond\":");
            try writeJsonString(w, ifn.cond);
            try w.writeAll(",\"then\":[");
            for (ifn.then, 0..) |binding, j| {
                if (j > 0) try w.writeByte(',');
                try emitANFBindingJson(w, binding);
            }
            try w.writeAll("],\"else\":[");
            for (ifn.@"else", 0..) |binding, j| {
                if (j > 0) try w.writeByte(',');
                try emitANFBindingJson(w, binding);
            }
            try w.writeByte(']');
            if (ifn.results.len > 0) {
                try w.writeAll(",\"results\":");
                try emitNameArrayJson(w, ifn.results);
            }
            try w.writeByte('}');
        },
        .loop => |ln| {
            try w.writeAll("{\"kind\":\"loop\",\"count\":");
            try w.print("{d}", .{ln.count});
            try w.writeAll(",\"iterVar\":");
            try writeJsonString(w, ln.iter_var);
            // Iteration i binds start + i * step (issue #121).
            try w.writeAll(",\"start\":");
            try emitConstValueJson(w, .{ .integer = ln.start });
            try w.print(",\"step\":{d}", .{ln.step});
            try w.writeAll(",\"body\":[");
            for (ln.body, 0..) |binding, j| {
                if (j > 0) try w.writeByte(',');
                try emitANFBindingJson(w, binding);
            }
            try w.writeAll("]}");
        },
        .assert => |a| {
            try w.writeAll("{\"kind\":\"assert\",\"value\":");
            try writeJsonString(w, a.value);
            if (a.is_auto_injected_state_check) try w.writeAll(",\"isAutoInjectedStateCheck\":true");
            try w.writeByte('}');
        },
        .update_prop => |up| {
            try w.writeAll("{\"kind\":\"update_prop\",\"name\":");
            try writeJsonString(w, up.name);
            try w.writeAll(",\"value\":");
            try writeJsonString(w, up.value);
            try w.writeByte('}');
        },
        .add_output => |ao| {
            try w.writeAll("{\"kind\":\"add_output\",\"satoshis\":");
            try writeJsonString(w, ao.satoshis);
            try w.writeAll(",\"stateValues\":");
            try emitNameArrayJson(w, ao.state_values);
            try w.writeAll(",\"preimage\":");
            try writeJsonString(w, ao.preimage);
            try w.writeByte('}');
        },
        .add_raw_output => |aro| {
            try w.writeAll("{\"kind\":\"add_raw_output\",\"satoshis\":");
            try writeJsonString(w, aro.satoshis);
            try w.writeAll(",\"scriptBytes\":");
            try writeJsonString(w, aro.script_bytes);
            try w.writeByte('}');
        },
        .add_data_output => |ado| {
            try w.writeAll("{\"kind\":\"add_data_output\",\"satoshis\":");
            try writeJsonString(w, ado.satoshis);
            try w.writeAll(",\"scriptBytes\":");
            try writeJsonString(w, ado.script_bytes);
            try w.writeByte('}');
        },
        .get_state_script => {
            try w.writeAll("{\"kind\":\"get_state_script\"}");
        },
        .check_preimage => |cp| {
            try w.writeAll("{\"kind\":\"check_preimage\",\"preimage\":");
            try writeJsonString(w, cp.preimage);
            // Issue #123: emit the non-default sighash flag only when set, so
            // the golden ANF for every existing (default ALL|FORKID) contract
            // is byte-identical.
            if (cp.sighash_flag != 0) {
                try w.print(",\"sighashFlag\":{d}", .{cp.sighash_flag});
            }
            if (cp.binding_variant_all) {
                try w.writeAll(",\"bindingVariant\":\"all\"");
            }
            try w.writeByte('}');
        },
        .deserialize_state => |ds| {
            try w.writeAll("{\"kind\":\"deserialize_state\",\"preimage\":");
            try writeJsonString(w, ds.preimage);
            try w.writeByte('}');
        },
        .array_literal => |al| {
            try w.writeAll("{\"kind\":\"array_literal\",\"elements\":");
            try emitNameArrayJson(w, al.elements);
            try w.writeByte('}');
        },
        .raw_script => |rs| {
            try w.writeAll("{\"kind\":\"raw_script\",\"bytes\":");
            try writeJsonString(w, rs.bytes);
            try w.print(",\"in_arity\":{d},\"out_arity\":{d}", .{ rs.in_arity, rs.out_arity });
            try w.writeByte('}');
        },
    }
}

fn emitConstValueJson(w: anytype, cv: types.ConstValue) !void {
    switch (cv) {
        .boolean => |b| try w.writeAll(if (b) "true" else "false"),
        // F-0290: past 2^53 - 1 a bare number is read back wrong by any double-based
        // JSON reader, the TS SDK included, so it takes the quoted form below.
        .integer => |n| if (n > ir_json.js_max_safe_integer or n < -ir_json.js_max_safe_integer)
            try w.print("\"{d}n\"", .{n})
        else
            try w.print("{d}", .{n}),
        .big_integer => |s| {
            // Canonical JS-BigInt encoding: quoted decimal string with `n`
            // suffix. Matches Go's `makeLoadConstInt` and Python's
            // `_make_load_const_int` so the ANF JSON round-trips byte-identically
            // across tiers for oversize literals.
            try w.writeByte('"');
            try w.writeAll(s);
            try w.writeAll("n\"");
        },
        .string => |s| try writeJsonString(w, s),
    }
}

// ============================================================================
// Tests
// ============================================================================

// F-0290: the artifact wrote an integer in (2^53 - 1, 2^127) as a bare JSON
// number, while the other six tiers and this tier's own --emit-ir quote it as
// "<n>n". Proves the constant writer's text on both sides of the boundary; does
// not prove the rest of the artifact.
test "emitConstValueJson: an integer a double cannot hold is quoted with the n suffix" {
    const Row = struct { value: i128, json: []const u8 };
    for ([_]Row{
        .{ .value = 9007199254740991, .json = "9007199254740991" },
        .{ .value = -9007199254740991, .json = "-9007199254740991" },
        .{ .value = 9007199254740993, .json = "\"9007199254740993n\"" },
        .{ .value = -9007199254740993, .json = "\"-9007199254740993n\"" },
    }) |row| {
        var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
        defer aw.deinit();
        try emitConstValueJson(&aw.writer, .{ .integer = row.value });
        try std.testing.expectEqualStrings(row.json, aw.written());
    }
}

test "emitStackInstruction — opcode" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .op = .op_dup });
    try std.testing.expectEqualSlices(u8, &.{0x76}, ctx.script_bytes.items);
    try std.testing.expectEqual(@as(usize, 1), ctx.asm_parts.items.len);
    try std.testing.expectEqualStrings("OP_DUP", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_int small" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_int = 5 });
    try std.testing.expectEqualSlices(u8, &.{0x55}, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("OP_5", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_int zero" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_int = 0 });
    try std.testing.expectEqualSlices(u8, &.{0x00}, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("OP_0", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_int negative one" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_int = -1 });
    try std.testing.expectEqualSlices(u8, &.{0x4f}, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("OP_1NEGATE", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_int large" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_int = 1000 });
    // 1000 = 0x03E8 LE -> e8 03, push: 02 e8 03
    try std.testing.expectEqualSlices(u8, &.{ 0x02, 0xe8, 0x03 }, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("<e803>", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_big_int_decimal secp256k1 group order" {
    // 256-bit constant from schnorr-zkp's s-bound assert.
    // Hex: FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    // Expected push: OP_PUSHBYTES_33 (0x21) followed by 33 magnitude bytes:
    //   value bytes in LE order, then a 0x00 sign byte (MSB of LE-last byte
    //   is 0xff so a 33rd zero byte is required to keep the value positive
    //   under Bitcoin Script's sign-magnitude convention).
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    const decimal: []const u8 = "115792089237316195423570985008687907852837564279074904382605163141518161494337";
    try emitStackInstruction(&ctx, .{ .push_big_int_decimal = decimal });

    const expected = [_]u8{
        0x21, // OP_PUSHBYTES_33
        0x41, 0x41, 0x36, 0xd0, 0x8c, 0x5e, 0xd2, 0xbf,
        0x3b, 0xa0, 0x48, 0xaf, 0xe6, 0xdc, 0xae, 0xba,
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x00, // positive sign byte
    };
    try std.testing.expectEqualSlices(u8, &expected, ctx.script_bytes.items);
}

test "emitStackInstruction — push_big_int_decimal small positive" {
    // Verify the helper also handles small in-range values correctly. The
    // caller is supposed to route these through `push_int` for the OP_N
    // shortcut, but the path itself must still emit a valid push.
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_big_int_decimal = "1000" });
    // 1000 = 0x03E8 LE -> e8 03, push: 02 e8 03
    try std.testing.expectEqualSlices(u8, &.{ 0x02, 0xe8, 0x03 }, ctx.script_bytes.items);
}

test "emitStackInstruction — push_big_int_decimal negative oversize" {
    // Sanity-check the negative path: a value whose magnitude already has
    // MSB set still gets a sign-extension byte, with the high bit flipped
    // by the caller.
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    // -((1 << 256) - 1) — magnitude is 32 bytes of 0xff; needs a 33rd 0x80 byte.
    const decimal: []const u8 = "-115792089237316195423570985008687907853269984665640564039457584007913129639935";
    try emitStackInstruction(&ctx, .{ .push_big_int_decimal = decimal });
    try std.testing.expectEqual(@as(usize, 34), ctx.script_bytes.items.len);
    try std.testing.expectEqual(@as(u8, 0x21), ctx.script_bytes.items[0]);
    // All 32 magnitude bytes are 0xff …
    var i: usize = 1;
    while (i <= 32) : (i += 1) {
        try std.testing.expectEqual(@as(u8, 0xff), ctx.script_bytes.items[i]);
    }
    // … and the trailing sign byte is 0x80.
    try std.testing.expectEqual(@as(u8, 0x80), ctx.script_bytes.items[33]);
}

test "emitStackInstruction — push_bool true" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_bool = true });
    try std.testing.expectEqualSlices(u8, &.{0x51}, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("OP_TRUE", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_bool false" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_bool = false });
    try std.testing.expectEqualSlices(u8, &.{0x00}, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("OP_FALSE", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_data" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_data = &.{ 0xaa, 0xbb, 0xcc } });
    try std.testing.expectEqualSlices(u8, &.{ 0x03, 0xaa, 0xbb, 0xcc }, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("<aabbcc>", ctx.asm_parts.items[0]);
}

test "emitStackInstruction — push_data uses OP_N for single-byte 1 through 16" {
    const allocator = std.testing.allocator;

    var value: u8 = 1;
    while (value <= 16) : (value += 1) {
        var ctx = EmitContext.init(allocator);
        defer ctx.deinit();

        try emitStackInstruction(&ctx, .{ .push_data = &.{value} });
        try std.testing.expectEqualSlices(u8, &.{@as(u8, 0x50 + value)}, ctx.script_bytes.items);
        const expected = try std.fmt.allocPrint(allocator, "OP_{d}", .{value});
        defer allocator.free(expected);
        try std.testing.expectEqualStrings(expected, ctx.asm_parts.items[0]);
    }
}

test "emitStackInstruction — push_data uses OP_1NEGATE for 0x81" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .push_data = &.{0x81} });
    try std.testing.expectEqualSlices(u8, &.{0x4f}, ctx.script_bytes.items);
    try std.testing.expectEqualStrings("OP_1NEGATE", ctx.asm_parts.items[0]);
}

test "emitStackOp — dup/swap/drop/nip/over/rot/tuck" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .dup = {} });
    try emitStackOp(&ctx, .{ .swap = {} });
    try emitStackOp(&ctx, .{ .drop = {} });
    try emitStackOp(&ctx, .{ .nip = {} });
    try emitStackOp(&ctx, .{ .over = {} });
    try emitStackOp(&ctx, .{ .rot = {} });
    try emitStackOp(&ctx, .{ .tuck = {} });

    try std.testing.expectEqualSlices(u8, &.{ 0x76, 0x7c, 0x75, 0x77, 0x78, 0x7b, 0x7d }, ctx.script_bytes.items);
}

test "emitStackOp — roll and pick" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .roll = 3 });
    try emitStackOp(&ctx, .{ .pick = 2 });

    // roll 3: push 3 (OP_3=0x53), OP_ROLL=0x7a
    // pick 2: push 2 (OP_2=0x52), OP_PICK=0x79
    try std.testing.expectEqualSlices(u8, &.{ 0x53, 0x7a, 0x52, 0x79 }, ctx.script_bytes.items);
}

test "emitStackOp — opcode by name" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .opcode = "OP_ADD" });
    try emitStackOp(&ctx, .{ .opcode = "OP_CHECKSIG" });

    try std.testing.expectEqualSlices(u8, &.{ 0x93, 0xac }, ctx.script_bytes.items);
}

test "emitStackOp — push values" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .push = .{ .integer = 42 } });
    try emitStackOp(&ctx, .{ .push = .{ .boolean = true } });
    try emitStackOp(&ctx, .{ .push = .{ .bytes = &.{ 0xab, 0xcd } } });

    // 42: push 01 2a
    // true: OP_1 = 51
    // bytes: push 02 ab cd
    try std.testing.expectEqualSlices(u8, &.{ 0x01, 0x2a, 0x51, 0x02, 0xab, 0xcd }, ctx.script_bytes.items);
}

test "emitStackOp — if/else" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    var then_ops = [_]types.StackOp{.{ .opcode = "OP_ADD" }};
    var else_ops = [_]types.StackOp{.{ .opcode = "OP_SUB" }};

    try emitStackOp(&ctx, .{ .@"if" = .{
        .then = &then_ops,
        .@"else" = &else_ops,
    } });

    // OP_IF(63) OP_ADD(93) OP_ELSE(67) OP_SUB(94) OP_ENDIF(68)
    try std.testing.expectEqualSlices(u8, &.{ 0x63, 0x93, 0x67, 0x94, 0x68 }, ctx.script_bytes.items);
}

test "emitStackOp — if without else" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    var then_ops = [_]types.StackOp{.{ .opcode = "OP_VERIFY" }};

    try emitStackOp(&ctx, .{ .@"if" = .{
        .then = &then_ops,
        .@"else" = null,
    } });

    // OP_IF(63) OP_VERIFY(69) OP_ENDIF(68)
    try std.testing.expectEqualSlices(u8, &.{ 0x63, 0x69, 0x68 }, ctx.script_bytes.items);
}

test "emitStackOp — placeholder" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try ctx.emitOpcode(.op_dup); // offset 0 -> 1
    try emitStackOp(&ctx, .{ .placeholder = .{ .param_index = 0, .param_name = "owner" } });

    try std.testing.expectEqual(@as(usize, 1), ctx.constructor_slots.items.len);
    try std.testing.expectEqual(@as(u32, 1), ctx.constructor_slots.items[0].byte_offset);
    try std.testing.expectEqual(@as(u32, 0), ctx.constructor_slots.items[0].param_index);
}

test "emitMethodScript — P2PKH pattern" {
    const allocator = std.testing.allocator;

    const instructions = [_]types.StackInstruction{
        .{ .op = .op_dup },
        .{ .op = .op_hash160 },
        .{ .push_data = &.{ 0xaa, 0xbb, 0xcc } },
        .{ .op = .op_equalverify },
        .{ .op = .op_checksig },
    };

    const hex = try emitMethodScript(allocator, &instructions);
    defer allocator.free(hex);

    try std.testing.expectEqualStrings("76a903aabbcc88ac", hex);
}

test "emitMethodScript — empty" {
    const allocator = std.testing.allocator;
    const hex = try emitMethodScript(allocator, &.{});
    defer allocator.free(hex);
    try std.testing.expectEqualStrings("", hex);
}

test "emitMethodScript — mixed ops and values" {
    const allocator = std.testing.allocator;

    const instructions = [_]types.StackInstruction{
        .{ .push_int = 3 },
        .{ .push_int = 5 },
        .{ .op = .op_add },
        .{ .push_int = 8 },
        .{ .op = .op_numequal },
    };

    const hex = try emitMethodScript(allocator, &instructions);
    defer allocator.free(hex);

    // OP_3=53, OP_5=55, OP_ADD=93, OP_8=58, OP_NUMEQUAL=9c
    try std.testing.expectEqualStrings("535593589c", hex);
}

test "emitMethodScript — booleans" {
    const allocator = std.testing.allocator;

    const instructions = [_]types.StackInstruction{
        .{ .push_bool = true },
        .{ .push_bool = false },
        .{ .op = .op_booland },
    };

    const hex = try emitMethodScript(allocator, &instructions);
    defer allocator.free(hex);

    // OP_1=51, OP_0=00, OP_BOOLAND=9a
    try std.testing.expectEqualStrings("51009a", hex);
}

test "emitMethodOps — tree-structured" {
    const allocator = std.testing.allocator;

    var then_ops = [_]types.StackOp{.{ .opcode = "OP_ADD" }};
    var else_ops = [_]types.StackOp{.{ .opcode = "OP_SUB" }};

    const ops = [_]types.StackOp{
        .{ .push = .{ .integer = 1 } },
        .{ .@"if" = .{ .then = &then_ops, .@"else" = &else_ops } },
    };

    const hex = try emitMethodOps(allocator, &ops);
    defer allocator.free(hex);

    // OP_1(51) OP_IF(63) OP_ADD(93) OP_ELSE(67) OP_SUB(94) OP_ENDIF(68)
    try std.testing.expectEqualStrings("516393679468", hex);
}

test "EmitContext — code separator tracking" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try ctx.emitOpcode(.op_dup); // offset 0
    try ctx.emitOpcode(.op_codeseparator); // offset 1
    try ctx.emitOpcode(.op_checksig); // offset 2

    try std.testing.expectEqual(@as(usize, 1), ctx.code_separator_indices.items.len);
    try std.testing.expectEqual(@as(u32, 1), ctx.code_separator_indices.items[0]);
}

test "EmitContext — constructor slot recording" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try ctx.emitOpcode(.op_dup); // 1 byte
    try ctx.recordConstructorSlot(0);
    try ctx.emitPushData(&.{ 0x01, 0x02 }); // 3 bytes (1 len + 2 data)
    try ctx.recordConstructorSlot(1);

    try std.testing.expectEqual(@as(usize, 2), ctx.constructor_slots.items.len);
    try std.testing.expectEqual(@as(u32, 1), ctx.constructor_slots.items[0].byte_offset);
    try std.testing.expectEqual(@as(u32, 0), ctx.constructor_slots.items[0].param_index);
    try std.testing.expectEqual(@as(u32, 4), ctx.constructor_slots.items[1].byte_offset);
    try std.testing.expectEqual(@as(u32, 1), ctx.constructor_slots.items[1].param_index);
}

test "EmitContext — getAsm" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try ctx.emitOpcode(.op_dup);
    try ctx.emitOpcode(.op_hash160);
    try ctx.emitOpcode(.op_equalverify);

    const asm_text = try ctx.getAsm();
    defer allocator.free(asm_text);

    try std.testing.expectEqualStrings("OP_DUP OP_HASH160 OP_EQUALVERIFY", asm_text);
}

test "EmitContext — getAsm empty" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    const asm_text = try ctx.getAsm();
    defer allocator.free(asm_text);

    try std.testing.expectEqualStrings("", asm_text);
}

test "dispatch table — single method (no dispatch)" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    var body = [_]types.StackOp{
        .{ .opcode = "OP_DUP" },
        .{ .opcode = "OP_CHECKSIG" },
    };
    const methods = [_]types.StackMethod{
        .{ .name = "unlock", .ops = &body, .max_stack_depth = 2 },
    };

    try emitDispatchTable(&ctx, &methods);

    const hex = try ctx.getHex();
    defer allocator.free(hex);

    // Single method: just the body, no dispatch overhead
    // OP_DUP=76, OP_CHECKSIG=ac
    try std.testing.expectEqualStrings("76ac", hex);
}

test "dispatch table — two methods" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    var body0 = [_]types.StackOp{.{ .opcode = "OP_ADD" }};
    var body1 = [_]types.StackOp{.{ .opcode = "OP_SUB" }};
    const methods = [_]types.StackMethod{
        .{ .name = "add", .ops = &body0, .max_stack_depth = 2 },
        .{ .name = "sub", .ops = &body1, .max_stack_depth = 2 },
    };

    try emitDispatchTable(&ctx, &methods);

    const hex = try ctx.getHex();
    defer allocator.free(hex);

    // Expected pattern (matches TS reference compiler):
    // method 0 (non-last): OP_DUP(76) OP_0(00) OP_NUMEQUAL(9c) OP_IF(63) OP_DROP(75) OP_ADD(93) OP_ELSE(67)
    // method 1 (last):     OP_1(51) OP_NUMEQUALVERIFY(9d) OP_SUB(94)
    // close:               OP_ENDIF(68)
    try std.testing.expectEqualStrings("76009c63759367519d9468", hex);

    const asm_text = try ctx.getAsm();
    defer allocator.free(asm_text);
    try std.testing.expectEqualStrings(
        "OP_DUP OP_0 OP_NUMEQUAL OP_IF OP_DROP OP_ADD OP_ELSE OP_1 OP_NUMEQUALVERIFY OP_SUB OP_ENDIF",
        asm_text,
    );
}

test "dispatch table — three methods" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    var body0 = [_]types.StackOp{.{ .opcode = "OP_ADD" }};
    var body1 = [_]types.StackOp{.{ .opcode = "OP_SUB" }};
    var body2 = [_]types.StackOp{.{ .opcode = "OP_MUL" }};
    const methods = [_]types.StackMethod{
        .{ .name = "add", .ops = &body0, .max_stack_depth = 2 },
        .{ .name = "sub", .ops = &body1, .max_stack_depth = 2 },
        .{ .name = "mul", .ops = &body2, .max_stack_depth = 2 },
    };

    try emitDispatchTable(&ctx, &methods);

    const hex = try ctx.getHex();
    defer allocator.free(hex);

    // Expected pattern (matches TS reference compiler):
    // method 0 (non-last): OP_DUP(76) OP_0(00) OP_NUMEQUAL(9c) OP_IF(63) OP_DROP(75) OP_ADD(93) OP_ELSE(67)
    // method 1 (non-last): OP_DUP(76) OP_1(51) OP_NUMEQUAL(9c) OP_IF(63) OP_DROP(75) OP_SUB(94) OP_ELSE(67)
    // method 2 (last):     OP_2(52) OP_NUMEQUALVERIFY(9d) OP_MUL(95)
    // close:               OP_ENDIF(68) OP_ENDIF(68)
    const expected = "76009c6375936776519c6375946752" ++ "9d" ++ "956868";
    try std.testing.expectEqualStrings(expected, hex);
}

test "dispatch table — empty methods list" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitDispatchTable(&ctx, &.{});

    try std.testing.expectEqual(@as(usize, 0), ctx.script_bytes.items.len);
}

test "emitArtifact — simple contract" {
    const allocator = std.testing.allocator;

    var body = [_]types.StackOp{
        .{ .opcode = "OP_DUP" },
        .{ .opcode = "OP_HASH160" },
        .{ .opcode = "OP_EQUALVERIFY" },
        .{ .opcode = "OP_CHECKSIG" },
    };
    var stack_methods = [_]types.StackMethod{
        .{ .name = "unlock", .ops = &body, .max_stack_depth = 4 },
    };

    var anf_params = [_]types.ANFParam{
        .{ .name = "sig", .type_name = "Sig" },
        .{ .name = "pubKey", .type_name = "PubKey" },
    };

    var ctor_params = [_]types.ANFParam{
        .{ .name = "pubKeyHash", .type_name = "Ripemd160" },
    };

    var anf_methods = [_]types.ANFMethod{
        .{
            .name = "constructor",
            .is_public = false,
            .params = &ctor_params,
            .bindings = &.{},
        },
        .{
            .name = "unlock",
            .is_public = true,
            .params = &anf_params,
            .bindings = &.{},
        },
    };

    var properties = [_]types.ANFProperty{
        .{ .name = "pubKeyHash", .type_name = "Ripemd160", .readonly = true },
    };

    const stack_program = types.StackProgram{
        .methods = &stack_methods,
        .contract_name = "P2PKH",
    };

    const anf_program = types.ANFProgram{
        .contract_name = "P2PKH",
        .properties = &properties,
        .methods = &anf_methods,
    };

    const json = try emitArtifact(allocator, stack_program, anf_program);
    defer allocator.free(json);

    // Verify it contains expected fields
    try std.testing.expect(std.mem.indexOf(u8, json, "\"contractName\":\"P2PKH\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"script\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"asm\":\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"abi\":{") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"constructor\":{\"params\":[") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"pubKeyHash\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"Ripemd160\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"methods\":[{\"name\":\"unlock\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"isPublic\":true") != null);

    // N-147: this fixture is stateless (no mutable properties), emits no
    // OP_CODESEPARATOR, and its hand-built `body` records no constructor-slot
    // placeholder — so, matching the TS assembler's omit-when-empty rule
    // (`packages/runar-compiler/src/artifact/assembler.ts`), `stateFields`,
    // `codeSeparatorIndex`, and `constructorSlots` must be ABSENT from the
    // artifact entirely, not present with an empty array / default 0. Zig
    // used to always emit all three.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"stateFields\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"codeSeparatorIndex\"") == null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"constructorSlots\"") == null);

    // Single-method contract: no dispatch table, just the body opcodes
    // 76 a9 88 ac = OP_DUP OP_HASH160 OP_EQUALVERIFY OP_CHECKSIG
    try std.testing.expect(std.mem.indexOf(u8, json, "76a988ac") != null);
}

test "emitArtifact — stateful contract with state fields" {
    const allocator = std.testing.allocator;

    var body = [_]types.StackOp{
        .{ .opcode = "OP_1ADD" },
        .{ .opcode = "OP_VERIFY" },
    };
    var stack_methods = [_]types.StackMethod{
        .{ .name = "increment", .ops = &body, .max_stack_depth = 2 },
    };

    var ctor_params = [_]types.ANFParam{
        .{ .name = "count", .type_name = "bigint" },
    };

    var anf_methods = [_]types.ANFMethod{
        .{
            .name = "constructor",
            .is_public = false,
            .params = &ctor_params,
            .bindings = &.{},
        },
        .{
            .name = "increment",
            .is_public = true,
            .params = &.{},
            .bindings = &.{},
        },
    };

    var properties = [_]types.ANFProperty{
        .{ .name = "count", .type_name = "bigint", .readonly = false },
        .{ .name = "owner", .type_name = "PubKey", .readonly = true },
    };

    const stack_program = types.StackProgram{
        .methods = &stack_methods,
        .contract_name = "Counter",
    };

    const anf_program = types.ANFProgram{
        .contract_name = "Counter",
        .properties = &properties,
        .methods = &anf_methods,
    };

    const json = try emitArtifact(allocator, stack_program, anf_program);
    defer allocator.free(json);

    // Stateful: only non-readonly properties are state fields
    try std.testing.expect(std.mem.indexOf(u8, json, "\"stateFields\":[{\"name\":\"count\",\"type\":\"bigint\",\"index\":0,\"ctorParamIndex\":0}]") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"contractName\":\"Counter\"") != null);
    // F-0209: constructor params come from the properties; this fixture's
    // constructor method omits `owner`, which has no initial value.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"constructor\":{\"params\":[{\"name\":\"count\",\"type\":\"bigint\"},{\"name\":\"owner\",\"type\":\"PubKey\"}]}") != null);
}

test "emitArtifact — state field index is the property's position, as in TS" {
    // `index` is the property's declaration position, as in the TS assembler
    // (ordering only). A readonly property ahead of a mutable one used to give
    // the mutable field index 0. The SDKs seed a field from
    // stateFields[].ctorParamIndex (F-0182), its constructor-arg position,
    // which here is also 1 (no initialized property precedes it).
    const allocator = std.testing.allocator;

    var body = [_]types.StackOp{.{ .opcode = "OP_1ADD" }};
    var stack_methods = [_]types.StackMethod{
        .{ .name = "deposit", .ops = &body, .max_stack_depth = 1 },
    };
    var ctor_params = [_]types.ANFParam{
        .{ .name = "owner", .type_name = "PubKey" },
        .{ .name = "balance", .type_name = "bigint" },
    };
    var anf_methods = [_]types.ANFMethod{
        .{ .name = "constructor", .is_public = false, .params = &ctor_params, .bindings = &.{} },
        .{ .name = "deposit", .is_public = true, .params = &.{}, .bindings = &.{} },
    };
    var properties = [_]types.ANFProperty{
        .{ .name = "owner", .type_name = "PubKey", .readonly = true },
        .{ .name = "balance", .type_name = "bigint", .readonly = false },
    };
    const stack_program = types.StackProgram{ .methods = &stack_methods, .contract_name = "FunctionPatterns" };
    const anf_program = types.ANFProgram{ .contract_name = "FunctionPatterns", .properties = &properties, .methods = &anf_methods };

    const json = try emitArtifact(allocator, stack_program, anf_program);
    defer allocator.free(json);

    try std.testing.expect(std.mem.indexOf(u8, json, "\"stateFields\":[{\"name\":\"balance\",\"type\":\"bigint\",\"index\":1,\"ctorParamIndex\":1}]") != null);
}

test "emitArtifact — a state field carries its property's initialValue, as in TS" {
    // TicTacToe: playerO and the cells have initializers and are not
    // constructor params, so their index lies past the constructor args. The
    // SDKs seed such a field from stateFields[].initialValue; without it they
    // fell back to 0 (and a 0 PubKey is refused).
    const allocator = std.testing.allocator;

    var body = [_]types.StackOp{.{ .opcode = "OP_1ADD" }};
    var stack_methods = [_]types.StackMethod{
        .{ .name = "move", .ops = &body, .max_stack_depth = 1 },
    };
    var ctor_params = [_]types.ANFParam{
        .{ .name = "playerX", .type_name = "PubKey" },
    };
    var anf_methods = [_]types.ANFMethod{
        .{ .name = "constructor", .is_public = false, .params = &ctor_params, .bindings = &.{} },
        .{ .name = "move", .is_public = true, .params = &.{}, .bindings = &.{} },
    };
    var properties = [_]types.ANFProperty{
        .{ .name = "playerX", .type_name = "PubKey", .readonly = false },
        .{ .name = "playerO", .type_name = "PubKey", .readonly = false, .initial_value = .{ .string = "02" ++ "00" ** 32 } },
        .{ .name = "turn", .type_name = "bigint", .readonly = false, .initial_value = .{ .integer = 0 } },
    };
    const stack_program = types.StackProgram{ .methods = &stack_methods, .contract_name = "TicTacToe" };
    const anf_program = types.ANFProgram{ .contract_name = "TicTacToe", .properties = &properties, .methods = &anf_methods };

    const json = try emitArtifact(allocator, stack_program, anf_program);
    defer allocator.free(json);

    try std.testing.expect(std.mem.indexOf(u8, json, "{\"name\":\"playerX\",\"type\":\"PubKey\",\"index\":0,\"ctorParamIndex\":0}") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "{\"name\":\"playerO\",\"type\":\"PubKey\",\"index\":1,\"initialValue\":\"02" ++ "00" ** 32 ++ "\"}") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "{\"name\":\"turn\",\"type\":\"bigint\",\"index\":2,\"initialValue\":0}") != null);
}

test "writeJsonString — escaping" {
    const allocator = std.testing.allocator;
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    defer buf.deinit(allocator);
    const w = opcodes.ArrayListWriter{ .list = &buf, .allocator = allocator };

    try writeJsonString(w, "hello \"world\"");
    try std.testing.expectEqualStrings("\"hello \\\"world\\\"\"", buf.items);

    buf.clearRetainingCapacity();
    try writeJsonString(w, "line1\nline2");
    try std.testing.expectEqualStrings("\"line1\\nline2\"", buf.items);

    buf.clearRetainingCapacity();
    try writeJsonString(w, "back\\slash");
    try std.testing.expectEqualStrings("\"back\\\\slash\"", buf.items);
}

test "push value encoding — bigint 0 uses OP_0" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .push = .{ .integer = 0 } });
    try std.testing.expectEqualSlices(u8, &.{0x00}, ctx.script_bytes.items);
}

test "push value encoding — bigint 1 through 16 uses OP_N" {
    const allocator = std.testing.allocator;

    var i: i64 = 1;
    while (i <= 16) : (i += 1) {
        var ctx = EmitContext.init(allocator);
        defer ctx.deinit();

        try emitStackOp(&ctx, .{ .push = .{ .integer = i } });
        try std.testing.expectEqual(@as(usize, 1), ctx.script_bytes.items.len);
        const expected_byte: u8 = @intCast(0x50 + @as(u8, @intCast(i)));
        try std.testing.expectEqual(expected_byte, ctx.script_bytes.items[0]);
    }
}

test "push value encoding — -1 uses OP_1NEGATE" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .push = .{ .integer = -1 } });
    try std.testing.expectEqualSlices(u8, &.{0x4f}, ctx.script_bytes.items);
}

test "push value encoding — bool true is OP_1" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .push = .{ .boolean = true } });
    try std.testing.expectEqualSlices(u8, &.{0x51}, ctx.script_bytes.items);
}

test "push value encoding — bool false is OP_0" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackOp(&ctx, .{ .push = .{ .boolean = false } });
    try std.testing.expectEqualSlices(u8, &.{0x00}, ctx.script_bytes.items);
}

// ---------------------------------------------------------------------------
// StateField re-grouping (FixedArray collapse)
// ---------------------------------------------------------------------------
//
// Mirrors packages/runar-compiler/src/artifact/assembler.ts `regroupOnePass`/
// `regroupSyntheticRuns`. Walks mutable (non-readonly) ANF properties and
// collapses runs whose innermost `synthetic_array_chain` level forms a
// contiguous 0..N-1 sequence under the same `base` name. Iterated until no
// chain has any unconsumed levels, so nested arrays collapse from innermost
// outward.

const RegroupFA = struct {
    element_type: []const u8,
    length: u32,
    synthetic_names: [][]const u8,
};

const RegroupEntry = struct {
    name: []const u8,
    type_str: []const u8,
    chain: []const types.SyntheticArrayLevel,
    index: u32,
    fixed_array: ?RegroupFA,
    /// A scalar field's property initializer (TS copies it onto the state
    /// field; the SDKs seed such a field from it). Not carried through a
    /// FixedArray regroup.
    initial_value: ?types.ConstValue = null,
};

/// F-0209: the constructor parameters, one per property without an initial
/// value. Caller frees the slice.
///
/// An uninitialized FixedArray leaf is refused. No source frontend makes a
/// FixedArray deploy-time, so only a hand-built IR has one. Grouping the leaves
/// into one parameter would give the ABI fewer entries than the slots count.
/// The Ruby and Python SDKs index the grouped arguments with the slot's
/// `paramIndex` as it stands, and then splice a later argument into the slot.
fn constructorParams(allocator: std.mem.Allocator, props: []const types.ANFProperty) ![]types.ANFProperty {
    var out: std.ArrayListUnmanaged(types.ANFProperty) = .empty;
    errdefer out.deinit(allocator);
    for (props) |p| {
        if (p.initial_value != null) continue;
        if (p.synthetic_array_chain) |chain| if (chain.len > 0) {
            std.log.warn(
                "property '{s}' is an element of FixedArray '{s}' and has no initial value: a constructor parameter cannot be a FixedArray",
                .{ p.name, chain[0].base },
            );
            return error.UninitializedFixedArrayProperty;
        };
        try out.append(allocator, p);
    }
    return out.toOwnedSlice(allocator);
}

/// F-0182: the `abi.constructor.params` position of the argument that seeds
/// the property at `index`: the deploy-time properties (no initial value)
/// declared before it. FixedArray leaves never count: `constructorParams`
/// refuses one without an initial value.
fn ctorParamIndexOf(props: []const types.ANFProperty, index: usize) usize {
    var n: usize = 0;
    for (props[0..index]) |p| {
        if (p.initial_value == null) n += 1;
    }
    return n;
}

fn regroupStateFields(allocator: std.mem.Allocator, props: []const types.ANFProperty) ![]RegroupEntry {
    var flat: std.ArrayListUnmanaged(RegroupEntry) = .empty;
    // `index` is the property's declaration position among ALL properties,
    // initialized ones included, as in the TS assembler. It is NOT the
    // constructor-arg position (F-0182): that is `ctorParamIndex`, emitted
    // alongside it.
    for (props, 0..) |p, prop_idx| {
        if (p.readonly) continue;
        const chain: []const types.SyntheticArrayLevel = if (p.synthetic_array_chain) |c| c else &.{};
        try flat.append(allocator, .{
            .name = p.name,
            .type_str = p.type_name,
            .chain = chain,
            .index = @intCast(prop_idx),
            .fixed_array = null,
            .initial_value = if (chain.len == 0) p.initial_value else null,
        });
    }

    var current = try flat.toOwnedSlice(allocator);
    var iter: usize = 0;
    while (iter < 1024) : (iter += 1) {
        const res = try regroupOnePass(allocator, current);
        allocator.free(current);
        current = res.out;
        if (!res.changed) return current;
    }
    return current;
}

fn freeRegroupedEntries(allocator: std.mem.Allocator, entries: []RegroupEntry) void {
    for (entries) |e| {
        if (e.fixed_array) |fa| {
            allocator.free(fa.synthetic_names);
        }
    }
    allocator.free(entries);
}

const PassResult = struct { out: []RegroupEntry, changed: bool };

fn regroupOnePass(allocator: std.mem.Allocator, entries: []const RegroupEntry) !PassResult {
    var out: std.ArrayListUnmanaged(RegroupEntry) = .empty;
    var changed = false;
    var i: usize = 0;
    while (i < entries.len) {
        const entry = entries[i];
        const chain_len = entry.chain.len;
        if (chain_len == 0) {
            try out.append(allocator, entry);
            i += 1;
            continue;
        }
        const marker = entry.chain[chain_len - 1];
        if (marker.index != 0) {
            // R-289: a sibling reaching the head of the loop has no run head
            // before it — the head consumes its whole run and advances past
            // it, so an index != 0 here means the chain was not written by
            // pass 3b. Emitting it as a scalar publishes an ABI the SDK reads
            // as N independent fields instead of one array, with no
            // diagnostic. The peers carry the detail in the error message;
            // a Zig error set cannot, so it is logged (the R-238 pattern).
            std.log.warn(
                "malformed synthetic-array chain on '{s}': element {d} of '{s}' appears without the element 0 that starts its run. Synthetic-array chains are written by the expand-fixed-arrays pass; this IR did not come from it",
                .{ entry.name, marker.index, marker.base },
            );
            return error.MalformedSyntheticArrayChain;
        }

        // Greedily extend: every follower must share the same innermost
        // {base, length}, carry the expected index = k, and have identical
        // current type.
        var run_count: u32 = 1;
        var j: usize = i + 1;
        while (j < entries.len and run_count < marker.length) : (j += 1) {
            const next = entries[j];
            if (next.chain.len == 0) break;
            const m2 = next.chain[next.chain.len - 1];
            if (!std.mem.eql(u8, m2.base, marker.base)) break;
            if (m2.length != marker.length) break;
            if (m2.index != run_count) break;
            if (!std.mem.eql(u8, next.type_str, entry.type_str)) break;
            run_count += 1;
        }
        if (run_count != marker.length) {
            // R-289: a well-formed expansion always emits all N siblings
            // contiguously, so a short run means the chain was not written by
            // pass 3b. Leaving them ungrouped published an ABI the SDK reads
            // as N independent fields instead of one array — a wrong state
            // layout from an artifact the compiler called valid.
            std.log.warn(
                "malformed synthetic-array chain on '{s}': '{s}' declares {d} elements but the contiguous run has {d}. Synthetic-array chains are written by the expand-fixed-arrays pass; this IR did not come from it",
                .{ entry.name, marker.base, marker.length, run_count },
            );
            return error.MalformedSyntheticArrayChain;
        }

        // Collapse the run.
        const inner_type = entry.type_str;
        const grouped_type = try std.fmt.allocPrint(allocator, "FixedArray<{s}, {d}>", .{ inner_type, marker.length });

        // Flatten synthetic names.
        var synth: std.ArrayListUnmanaged([]const u8) = .empty;
        var k: usize = 0;
        while (k < run_count) : (k += 1) {
            const child = entries[i + k];
            if (child.fixed_array) |fa| {
                for (fa.synthetic_names) |sn| try synth.append(allocator, sn);
            } else {
                try synth.append(allocator, child.name);
            }
        }

        try out.append(allocator, .{
            .name = marker.base,
            .type_str = grouped_type,
            .chain = entry.chain[0 .. chain_len - 1],
            .index = entry.index,
            .fixed_array = .{
                .element_type = inner_type,
                .length = marker.length,
                .synthetic_names = try synth.toOwnedSlice(allocator),
            },
        });
        i += run_count;
        changed = true;
    }
    return .{ .out = try out.toOwnedSlice(allocator), .changed = changed };
}

test "byte offset tracking" {
    const allocator = std.testing.allocator;
    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try ctx.emitOpcode(.op_dup); // 1 byte
    try std.testing.expectEqual(@as(u32, 1), ctx.byte_offset);

    try ctx.emitPushData(&.{ 0x01, 0x02, 0x03 }); // 1 len + 3 data = 4 bytes
    try std.testing.expectEqual(@as(u32, 5), ctx.byte_offset);

    try ctx.emitScriptNumber(7); // OP_7 = 1 byte
    try std.testing.expectEqual(@as(u32, 6), ctx.byte_offset);

    try ctx.emitScriptNumber(1000); // 1 len + 2 data = 3 bytes
    try std.testing.expectEqual(@as(u32, 9), ctx.byte_offset);
}

// ---------------------------------------------------------------------------
// raw_script ANF round-trip: lower a single raw_script binding to stack IR,
// emit, and verify the output hex equals the input bytes verbatim and a
// RawScriptSpan was recorded. Mirrors Go's TestEmit_RawScriptRoundTrip.
// ---------------------------------------------------------------------------

test "emit raw_script round-trip writes bytes verbatim and records a span" {
    const allocator = std.testing.allocator;

    // Bytes "5152935987" = OP_1 OP_2 OP_ADD OP_3 OP_EQUAL — an arbitrary
    // opaque span the emitter must write verbatim. The Go reference uses
    // the same bytes for parity.
    const raw_hex = "5152935987";
    const raw_bytes = try opcodes.hexToBytes(allocator, raw_hex);
    defer allocator.free(raw_bytes);

    var ctx = EmitContext.init(allocator);
    defer ctx.deinit();

    try emitStackInstruction(&ctx, .{ .raw_bytes = .{
        .bytes = raw_bytes,
        .in_arity = 0,
        .out_arity = 1,
    } });

    const hex = try ctx.getHex();
    defer allocator.free(hex);

    try std.testing.expectEqualStrings(raw_hex, hex);
    try std.testing.expectEqual(@as(usize, 1), ctx.raw_script_spans.items.len);
    const span = ctx.raw_script_spans.items[0];
    try std.testing.expectEqual(@as(u32, 0), span.offset);
    try std.testing.expectEqual(@as(u32, raw_hex.len / 2), span.length);
    try std.testing.expectEqual(@as(i32, 0), span.in_arity);
    try std.testing.expectEqual(@as(i32, 1), span.out_arity);
}

// F-0197: the source map's opcode index counted a whole raw byte span (the
// checkPreimage binding block, an asm() body) as one opcode, while every
// consumer counts script opcodes, so every later mapping pointed too early.
//
// What this proves: the op after a raw span gets the index of the opcode it is
// in the script, for pushes of every encoding and for truncated bodies. The
// same table is in all seven tiers.
// What it does not prove: the other tiers, or the line/column of a mapping.
test "F-0197: a raw span advances the opcode index by the opcodes it holds" {
    const allocator = std.testing.allocator;
    const Span = struct { hex: []const u8, count: u32 };
    const spans = [_]Span{
        .{ .hex = "51", .count = 1 },
        .{ .hex = "515293", .count = 3 },
        .{ .hex = "004f75", .count = 3 },
        .{ .hex = "0351525375", .count = 2 }, // direct push whose data looks like opcodes
        .{ .hex = "4c02515175", .count = 2 },
        .{ .hex = "4d0200515175", .count = 2 },
        .{ .hex = "4e02000000515175", .count = 2 },
        .{ .hex = "055151", .count = 1 }, // truncated pushes run to the end of the span
        .{ .hex = "514c", .count = 2 },
        .{ .hex = "4d01", .count = 1 },
        .{ .hex = "4dffff51", .count = 1 },
        .{ .hex = "4e0000", .count = 1 },
        .{ .hex = "4effffffff51", .count = 1 },
    };
    for (spans) |span| {
        const bytes = try opcodes.hexToBytes(allocator, span.hex);
        defer allocator.free(bytes);
        var ctx = EmitContext.init(allocator);
        defer ctx.deinit();

        ctx.pending_source_loc = .{ .file = "C.runar.ts", .line = 1, .column = 1 };
        try emitStackInstruction(&ctx, .{ .raw_bytes = .{ .bytes = bytes, .in_arity = 0, .out_arity = 0 } });
        ctx.pending_source_loc = .{ .file = "C.runar.ts", .line = 2, .column = 1 };
        try emitStackInstruction(&ctx, .{ .op = .op_add });

        // One mapping for the whole span, at its first opcode.
        const map = ctx.source_map.items;
        try std.testing.expectEqual(@as(usize, 2), map.len);
        try std.testing.expectEqual(@as(u32, 0), map[0].opcode_index);
        try std.testing.expectEqual(span.count, map[1].opcode_index);
    }
}

test "formatBuildTimestamp - matches Go time.RFC3339 in UTC" {
    var buf: [BUILD_TIMESTAMP_LEN]u8 = undefined;
    try std.testing.expectEqualStrings("2023-11-14T22:13:20Z", formatBuildTimestamp(&buf, 1700000000));
    try std.testing.expectEqualStrings("1970-01-01T00:00:00Z", formatBuildTimestamp(&buf, 0));
    // Leap day, last second of a day.
    try std.testing.expectEqualStrings("2024-02-29T23:59:59Z", formatBuildTimestamp(&buf, 1709251199));
}
