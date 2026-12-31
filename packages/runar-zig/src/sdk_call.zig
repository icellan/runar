const std = @import("std");
const bsvz = @import("bsvz");
const types = @import("sdk_types.zig");
const state_mod = @import("sdk_state.zig");
const deploy_mod = @import("sdk_deploy.zig");
const provider_mod = @import("sdk_provider.zig");

// ---------------------------------------------------------------------------
// Transaction construction for method invocation
// ---------------------------------------------------------------------------

pub const CallBuildOptions = struct {
    contract_outputs: []const types.ContractOutput = &.{},
    /// Data outputs declared via `this.addDataOutput(...)` in the method
    /// body. Emitted between the contract (state) outputs and the change
    /// output, in declaration order — matching the compile-time
    /// continuation-hash layout.
    data_outputs: []const types.ContractOutput = &.{},
    /// Extra contract inputs (e.g. `merge` on a fungible token spends two
    /// contract UTXOs into one). Each entry carries its own pre-built
    /// unlocking script (typically a stateful unlock with placeholder
    /// preimage during the pre-convergence pass). Inserted in the input
    /// list immediately after the primary contract input and before any
    /// P2PKH funding inputs. Mirrors Go's `AdditionalContractInputs`
    /// inside `BuildCallOptions`.
    additional_contract_inputs: []const AdditionalContractInput = &.{},
    /// Override the call tx's nLockTime. `null` → defaults to 0 (legacy).
    /// Non-null writes the value into the locktime field. Required for
    /// contracts that assert `extractLocktime(preimage) >= deadline`
    /// (e.g. auction close/claim).
    locktime: ?u32 = null,
    /// Override the nSequence written onto EVERY input of the call tx (issue
    /// #131). `null` → zero-config default: 0xfffffffe when `locktime` is set
    /// and non-zero (non-final, so consensus actually enforces nLockTime), else
    /// 0xffffffff (final, legacy). Set explicitly only for RBF or custom
    /// relative-locktime scenarios.
    sequence: ?u32 = null,
    /// nVersion of the call tx: 2 for a method with bindingVariant "all" (F-0901).
    version: i32 = 1,
};

/// Resolve the nSequence written onto every call-tx input (issue #131). An
/// explicit `sequence` always wins; otherwise all-0xffffffff (final) inputs make
/// nLockTime a consensus no-op, so default to 0xfffffffe (non-final) when a
/// non-zero locktime is set, else keep 0xffffffff. Shared by buildCallTransaction
/// and the terminal-path tx builder so both sites stay byte-consistent.
pub fn resolveInputSequence(locktime: u32, sequence: ?u32) u32 {
    if (sequence) |s| return s;
    if (locktime != 0) return 0xfffffffe;
    return 0xffffffff;
}

/// AdditionalContractInput pairs an extra contract UTXO with its
/// (placeholder-or-real) unlocking script for the same tx. Mirrors Go's
/// `AdditionalContractInput`.
pub const AdditionalContractInput = struct {
    utxo: types.UTXO,
    unlocking_script: []const u8,
};

pub const CallResult = struct {
    tx_hex: []u8,
    input_count: usize,
    change_amount: i64,

    pub fn deinit(self: *CallResult, allocator: std.mem.Allocator) void {
        allocator.free(self.tx_hex);
        self.* = .{ .tx_hex = &.{}, .input_count = 0, .change_amount = 0 };
    }
};

/// BuildCallTransaction builds a Transaction that spends a contract UTXO.
///
/// Input 0: the current contract UTXO with the given unlocking script.
/// Additional inputs: funding UTXOs if provided.
/// Output 0 (optional): new contract UTXO with updated locking script.
/// Last output (optional): change.
pub fn buildCallTransaction(
    allocator: std.mem.Allocator,
    current_utxo: types.UTXO,
    unlocking_script_hex: []const u8,
    new_locking_script_hex: []const u8,
    new_satoshis: i64,
    change_address: ?[]const u8,
    additional_utxos: []const types.UTXO,
    fee_rate_in: i64,
    opts: ?*const CallBuildOptions,
) !CallResult {
    if (fee_rate_in < 0) return error.InvalidFeeRate;

    // Determine contract outputs
    var contract_outputs: std.ArrayListUnmanaged(types.ContractOutput) = .empty;
    defer contract_outputs.deinit(allocator);

    if (opts != null and opts.?.contract_outputs.len > 0) {
        try contract_outputs.appendSlice(allocator, opts.?.contract_outputs);
    } else if (new_locking_script_hex.len > 0) {
        const sats = if (new_satoshis > 0) new_satoshis else current_utxo.satoshis;
        try contract_outputs.append(allocator, .{ .script = new_locking_script_hex, .satoshis = sats });
    }

    const data_outputs: []const types.ContractOutput =
        if (opts != null) opts.?.data_outputs else &.{};

    const extra_contract_inputs: []const AdditionalContractInput =
        if (opts != null) opts.?.additional_contract_inputs else &.{};

    // Calculate total inputs. F-0639: checked, because these amounts come from
    // the caller and the provider; an overflowing sum used to panic (Debug,
    // ReleaseSafe) or wrap (ReleaseFast) into a plausible-looking total.
    var total_input: i64 = current_utxo.satoshis;
    for (extra_contract_inputs) |ci| total_input = std.math.add(i64, total_input, ci.utxo.satoshis) catch return error.InvalidSatoshis;
    for (additional_utxos) |u| total_input = std.math.add(i64, total_input, u.satoshis) catch return error.InvalidSatoshis;

    var contract_output_sats: i64 = 0;
    for (contract_outputs.items) |co| contract_output_sats = std.math.add(i64, contract_output_sats, co.satoshis) catch return error.InvalidSatoshis;
    for (data_outputs) |do_| contract_output_sats = std.math.add(i64, contract_output_sats, do_.satoshis) catch return error.InvalidSatoshis;

    // Estimate fee
    const input0_script_len = unlocking_script_hex.len / 2;
    const input0_size = 32 + 4 + varIntByteSize(input0_script_len) + input0_script_len + 4;
    var extra_contract_inputs_size: usize = 0;
    for (extra_contract_inputs) |ci| {
        const ci_script_len = ci.unlocking_script.len / 2;
        extra_contract_inputs_size += 32 + 4 + varIntByteSize(ci_script_len) + ci_script_len + 4;
    }
    const p2pkh_inputs_size = additional_utxos.len * 148;
    const inputs_size = input0_size + extra_contract_inputs_size + p2pkh_inputs_size;

    var outputs_size: usize = 0;
    for (contract_outputs.items) |co| {
        const script_len = co.script.len / 2;
        outputs_size += 8 + varIntByteSize(script_len) + script_len;
    }
    for (data_outputs) |do_| {
        const script_len = do_.script.len / 2;
        outputs_size += 8 + varIntByteSize(script_len) + script_len;
    }
    if (change_address != null) {
        outputs_size += 34; // P2PKH change
    }
    const estimated_size: i64 = std.math.cast(i64, 10 + inputs_size + outputs_size) orelse return error.FeeOverflow;
    // F-0639: a caller-supplied fee rate times the size overflowed i64.
    const fee_numerator = std.math.mul(i64, estimated_size, fee_rate_in) catch return error.FeeOverflow;
    const fee = @divTrunc(std.math.add(i64, fee_numerator, 999) catch return error.FeeOverflow, 1000);

    const change = std.math.sub(i64, std.math.sub(i64, total_input, contract_output_sats) catch return error.InvalidSatoshis, fee) catch return error.InvalidSatoshis;

    // Fail closed only when the inputs cannot cover the (non-change) contract +
    // data outputs — the tx would spend more than it takes in and can never
    // confirm (finding C3). Do NOT reject merely because change < 0: an
    // exact-cover continuation (issue #116) keeps the full input value and adds
    // no funding, so change == -fee (negative) even though the zero-fee tx is
    // valid and the covenant accepts a no-change spend. contract_output_sats
    // already includes data outputs; the change output is still omitted below
    // whenever change is not positive.
    if (total_input < contract_output_sats) return error.InsufficientFunds;

    // Build transaction using bsvz Builder
    var builder = bsvz.transaction.Builder.init(allocator);
    defer builder.deinit();

    // Locktime: default 0 (legacy); overridable via CallBuildOptions.locktime
    // for contracts asserting extractLocktime(preimage) >= deadline.
    var lock_time: u32 = 0;
    var seq_override: ?u32 = null;
    if (opts) |o| {
        if (o.locktime) |lt| lock_time = lt;
        seq_override = o.sequence;
    }
    builder.lock_time = lock_time;
    if (opts) |o| builder.version = o.version;
    // nSequence for every input (issue #131): non-final (0xfffffffe) when a
    // non-zero locktime is set so consensus enforces nLockTime, else final
    // (0xffffffff); an explicit override always wins.
    const input_sequence = resolveInputSequence(lock_time, seq_override);

    // Input 0: contract UTXO with unlocking script
    {
        const txid_chain = bsvz.primitives.chainhash.Hash.fromHex(current_utxo.txid) catch return error.OutOfMemory;
        const txid_hash = bsvz.crypto.Hash256{ .bytes = txid_chain.bytes };
        const unlock_bytes = try bsvz.primitives.hex.decode(allocator, unlocking_script_hex);
        defer allocator.free(unlock_bytes);
        const utxo_script_bytes = try bsvz.primitives.hex.decode(allocator, current_utxo.script);
        defer allocator.free(utxo_script_bytes);

        try builder.addInput(.{
            .previous_outpoint = .{
                .txid = txid_hash,
                // F-0639: a negative output_index was an unchecked cast.
                .index = std.math.cast(u32, current_utxo.output_index) orelse return error.InvalidOutputIndex,
            },
            .unlocking_script = bsvz.script.Script.init(unlock_bytes),
            .sequence = input_sequence,
            .source_output = .{
                .satoshis = current_utxo.satoshis,
                .locking_script = bsvz.script.Script.init(utxo_script_bytes),
            },
        });
    }

    // Additional contract inputs (each with its own pre-built unlocking script)
    for (extra_contract_inputs) |ci| {
        const txid_chain = bsvz.primitives.chainhash.Hash.fromHex(ci.utxo.txid) catch return error.OutOfMemory;
        const txid_hash = bsvz.crypto.Hash256{ .bytes = txid_chain.bytes };
        const ci_unlock_bytes = try bsvz.primitives.hex.decode(allocator, ci.unlocking_script);
        defer allocator.free(ci_unlock_bytes);
        const ci_script_bytes = try bsvz.primitives.hex.decode(allocator, ci.utxo.script);
        defer allocator.free(ci_script_bytes);

        try builder.addInput(.{
            .previous_outpoint = .{
                .txid = txid_hash,
                .index = std.math.cast(u32, ci.utxo.output_index) orelse return error.InvalidOutputIndex,
            },
            .unlocking_script = bsvz.script.Script.init(ci_unlock_bytes),
            .sequence = input_sequence,
            .source_output = .{
                .satoshis = ci.utxo.satoshis,
                .locking_script = bsvz.script.Script.init(ci_script_bytes),
            },
        });
    }

    // P2PKH funding inputs (unsigned — empty script)
    for (additional_utxos) |utxo| {
        const txid_chain = bsvz.primitives.chainhash.Hash.fromHex(utxo.txid) catch return error.OutOfMemory;
        const txid_hash = bsvz.crypto.Hash256{ .bytes = txid_chain.bytes };
        const utxo_script_bytes = try bsvz.primitives.hex.decode(allocator, utxo.script);
        defer allocator.free(utxo_script_bytes);

        try builder.addInput(.{
            .previous_outpoint = .{
                .txid = txid_hash,
                .index = std.math.cast(u32, utxo.output_index) orelse return error.InvalidOutputIndex,
            },
            .unlocking_script = .empty(),
            .sequence = input_sequence,
            .source_output = .{
                .satoshis = utxo.satoshis,
                .locking_script = bsvz.script.Script.init(utxo_script_bytes),
            },
        });
    }

    // Contract outputs
    for (contract_outputs.items) |co| {
        const co_bytes = try bsvz.primitives.hex.decode(allocator, co.script);
        defer allocator.free(co_bytes);
        try builder.addOutput(.{
            .satoshis = co.satoshis,
            .locking_script = bsvz.script.Script.init(co_bytes),
        });
    }

    // Data outputs (from this.addDataOutput in method body). Emitted
    // after state outputs and before change to match the continuation
    // hash the compiler embedded in the locking script.
    for (data_outputs) |do_| {
        const do_bytes = try bsvz.primitives.hex.decode(allocator, do_.script);
        defer allocator.free(do_bytes);
        try builder.addOutput(.{
            .satoshis = do_.satoshis,
            .locking_script = bsvz.script.Script.init(do_bytes),
        });
    }

    // Change output
    if (change > 0) {
        if (change_address) |addr| {
            // F-0392: as in deploy, a bare 40-hex pubkey hash is an "address"
            // here too, in every SDK's options.changeAddress, and
            // payToAddress only takes Base58Check.
            if (addr.len == 40 and deploy_mod.isHex(addr)) {
                const change_script_hex = try deploy_mod.buildP2PKHScript(allocator, addr);
                defer allocator.free(change_script_hex);
                const change_script = try bsvz.primitives.hex.decode(allocator, change_script_hex);
                defer allocator.free(change_script);
                try builder.addOutput(.{
                    .satoshis = change,
                    .locking_script = bsvz.script.Script.init(change_script),
                });
            } else {
                try builder.payToAddress(addr, change);
            }
        }
    }

    // Build and serialize
    var tx = try builder.build();
    defer tx.deinit(allocator);

    const serialized = try tx.serialize(allocator);
    defer allocator.free(serialized);

    const hex_buf = try allocator.alloc(u8, serialized.len * 2);
    _ = try bsvz.primitives.hex.encodeLower(serialized, hex_buf);

    return .{
        .tx_hex = hex_buf,
        .input_count = 1 + extra_contract_inputs.len + additional_utxos.len,
        .change_amount = if (change > 0) change else 0,
    };
}

/// Resolve a list of user-facing TerminalOutput records (with optional
/// `address` or `script_hex`) into the SDK-internal `ContractOutput`
/// list expected by `CallOptions.terminal_outputs`. Each entry must
/// supply exactly one of `address` (which is converted to a P2PKH
/// locking script) or `script_hex` (used as the locking script
/// directly). The returned slice and every entry's `script` field are
/// allocated from `allocator`; the caller owns them.
pub fn resolveTerminalOutputs(
    allocator: std.mem.Allocator,
    outputs: []const types.TerminalOutput,
) ![]types.ContractOutput {
    var resolved = try allocator.alloc(types.ContractOutput, outputs.len);
    // F-0021: free only the slots written so far. The slice is allocated
    // undefined, so walking all of it on error freed garbage pointers.
    var filled: usize = 0;
    errdefer {
        for (resolved[0..filled]) |co| if (co.script.len > 0) allocator.free(@constCast(co.script));
        allocator.free(resolved);
    }
    for (outputs, 0..) |o, i| {
        const script_hex: []u8 = if (o.script_hex) |sh|
            try allocator.dupe(u8, sh)
        else if (o.address) |addr|
            try deploy_mod.buildP2PKHScript(allocator, addr)
        else
            return error.InvalidTerminalOutput;
        resolved[i] = .{ .script = script_hex, .satoshis = o.satoshis };
        filled = i + 1;
    }
    return resolved;
}

/// Free a list of resolved terminal outputs allocated by
/// `resolveTerminalOutputs`.
pub fn freeResolvedTerminalOutputs(
    allocator: std.mem.Allocator,
    outputs: []types.ContractOutput,
) void {
    for (outputs) |co| if (co.script.len > 0) allocator.free(@constCast(co.script));
    allocator.free(outputs);
}

fn varIntByteSize(n: usize) usize {
    if (n < 0xfd) return 1;
    if (n <= 0xffff) return 3;
    if (n <= 0xffffffff) return 5;
    return 9;
}

/// EstimateCallFee estimates the fee for a call transaction. Mirrors the TS
/// `estimateCallFee` semantics: accounts for the contract spending input
/// (including its unlocking script), any P2PKH funding inputs (148 bytes each),
/// each contract continuation output, and an optional P2PKH change output.
/// `fee_rate_in` is satoshis per KB; 0 is a valid rate, and a negative one counts
/// as 100 (see `estimateDeployFee`).
pub fn estimateCallFee(
    unlocking_script_byte_len: usize,
    continuation_script_byte_lens: []const usize,
    num_additional_utxos: usize,
    has_change: bool,
    fee_rate_in: i64,
) i64 {
    const tx_overhead: usize = 10;
    const input0_size: usize = 32 + 4 + varIntByteSize(unlocking_script_byte_len) + unlocking_script_byte_len + 4;
    const p2pkh_inputs_size: usize = num_additional_utxos * 148;
    var outputs_size: usize = 0;
    for (continuation_script_byte_lens) |n| {
        outputs_size += 8 + varIntByteSize(n) + n;
    }
    if (has_change) outputs_size += 34;
    const total: i64 = std.math.cast(i64, tx_overhead + input0_size + p2pkh_inputs_size + outputs_size) orelse return std.math.maxInt(i64);
    const rate: i64 = if (fee_rate_in >= 0) fee_rate_in else 100;
    // F-0639: an estimate that does not fit in i64 saturates rather than
    // panicking or wrapping; no funding set can cover maxInt(i64), so the
    // caller's selection then fails closed.
    const numerator = std.math.mul(i64, total, rate) catch return std.math.maxInt(i64);
    return @divTrunc(std.math.add(i64, numerator, 999) catch return std.math.maxInt(i64), 1000);
}

/// What a terminal call may always burn as fee (F-0071).
pub const TERMINAL_FEE_FLOOR_SATS: i64 = 50_000;
/// Above the floor, a terminal call may pay this many times the estimated fee (F-0071).
const TERMINAL_FEE_MULTIPLE: i64 = 10;

/// The highest fee a terminal call with `terminal_outputs` may pay without
/// `CallOptions.allow_high_fee` (F-0071). Identical in all seven SDKs:
///
///   max(50_000, 10 * ceil(tx_size_bytes * max(fee_rate, 100) / 1000))
///
/// The estimate is the one the builders use (size times sat/KB). A provider rate
/// below the 100 sat/KB default does not lower the bound, so a caller who pays
/// the default rate for a large script is never refused.
pub fn terminalFeeBound(tx_size_bytes: usize, fee_rate: i64) i64 {
    const size = std.math.cast(i64, tx_size_bytes) orelse return std.math.maxInt(i64);
    const estimate = @divTrunc(size *| @max(fee_rate, 100) +| 999, 1000);
    return @max(TERMINAL_FEE_FLOOR_SATS, TERMINAL_FEE_MULTIPLE *| estimate);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "buildCallTransaction with stateless contract" {
    const allocator = std.testing.allocator;

    const contract_utxo = types.UTXO{
        .txid = "aa" ** 32,
        .output_index = 0,
        .satoshis = 1000,
        .script = "5100", // OP_1 OP_0
    };

    // Simple unlocking script: OP_1
    var result = try buildCallTransaction(
        allocator,
        contract_utxo,
        "51", // unlocking script: OP_1
        "", // no new locking script (stateless)
        0,
        null,
        &.{}, // no additional utxos
        100,
        null,
    );
    defer result.deinit(allocator);

    try std.testing.expect(result.tx_hex.len > 0);
    try std.testing.expectEqual(@as(usize, 1), result.input_count);
}

test "buildCallTransaction fails closed on underfunded call (change < 0) — finding C3" {
    const allocator = std.testing.allocator;

    const contract_utxo = types.UTXO{
        .txid = "aa" ** 32,
        .output_index = 0,
        .satoshis = 1000,
        .script = "5100",
    };

    // A continuation output demanding 2000 sats out of a single 1000-sat input
    // (plus a positive fee) makes change strictly negative. The call MUST fail
    // closed with InsufficientFunds — not silently clamp change to 0 and return
    // a "successful" tx that a continuation covenant rejects on broadcast.
    try std.testing.expectError(error.InsufficientFunds, buildCallTransaction(
        allocator,
        contract_utxo,
        "51", // unlocking: OP_1
        "51", // new locking script (continuation)
        2000, // new_satoshis > total_input → underfunded
        "1BitcoinEaterAddressDontSendf59kuE",
        &.{}, // no funding inputs
        100,
        null,
    ));
}

test "buildCallTransaction keeps exact-cover (change == 0) as an omit (issue #116)" {
    const allocator = std.testing.allocator;

    // Exact-cover: total_input == contract_output_sats + fee, so change is
    // exactly 0. Fee is deterministic here: one input with a 1-byte unlocking
    // script "51" → input0_size = 32+4+1+1+4 = 42; one 1-byte continuation
    // output "51" → 8+1+1 = 10; no change output (null address). estimated_size
    // = 10 + 42 + 10 = 62; at 1000 sat/KB the fee is 62. With new_satoshis
    // 1000 and a 1062-sat input, change = 1062 - 1000 - 62 = 0. The change < 0
    // guard MUST NOT fire on this path — it stays an omit (change_amount == 0),
    // matching the continuation covenant that hashes [continuation] only when
    // change is exactly 0.
    //
    // F-1196: `change_amount` reports a negative change as 0 too, so the case
    // with one more satoshi is what pins the fee from above.
    for ([_]i64{ 0, 1 }) |surplus| {
        var result = try buildCallTransaction(
            allocator,
            .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 1062 + surplus, .script = "5100" },
            "51", // 1-byte unlocking script
            "51", // 1-byte continuation locking script
            1000, // new_satoshis
            null, // no change address → no change output
            &.{},
            1000,
            null,
        );
        defer result.deinit(allocator);

        try std.testing.expectEqual(surplus, result.change_amount);
        var tx = try parseTxHex(allocator, result.tx_hex);
        defer tx.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), tx.outputs.len);
        try std.testing.expectEqual(@as(i64, 1000), tx.outputs[0].satoshis);
    }

    // At 100 sat/KB the same 62 bytes cost 6.2, which rounds up to 7.
    for ([_]i64{ 0, 1 }) |surplus| {
        var result = try buildCallTransaction(
            allocator,
            .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 1007 + surplus, .script = "5100" },
            "51",
            "51",
            1000,
            null,
            &.{},
            100,
            null,
        );
        defer result.deinit(allocator);
        try std.testing.expectEqual(surplus, result.change_amount);
    }
}

fn parseTxHex(allocator: std.mem.Allocator, tx_hex: []const u8) !bsvz.transaction.Transaction {
    const raw = try bsvz.primitives.hex.decode(allocator, tx_hex);
    defer allocator.free(raw);
    return bsvz.transaction.Transaction.parse(allocator, raw);
}

// F-1196: the full layout. The covenant hashes the outputs in this order, and
// the extra contract input comes before the funding inputs.
//
// Proves: count, order, scripts and amounts of the inputs and outputs, and the
// exact change. Does NOT prove: that the covenant accepts them.
test "buildCallTransaction places data outputs, extra contract inputs and change (F-1196)" {
    const allocator = std.testing.allocator;
    const change_script = "76a914" ++ "cd" ** 20 ++ "88ac";
    const opts = CallBuildOptions{
        .data_outputs = &.{.{ .satoshis = 3, .script = "6a" }},
        .additional_contract_inputs = &.{.{
            .utxo = .{ .txid = "bb" ** 32, .output_index = 1, .satoshis = 2000, .script = "5100" },
            .unlocking_script = "5151",
        }},
    };
    var result = try buildCallTransaction(
        allocator,
        .{ .txid = "aa" ** 32, .output_index = 0, .satoshis = 1000, .script = "5100" },
        "51",
        "52",
        2500,
        "cd" ** 20,
        &.{.{ .txid = "cc" ** 32, .output_index = 2, .satoshis = 5000, .script = change_script }},
        1000,
        &opts,
    );
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), result.input_count);

    var tx = try parseTxHex(allocator, result.tx_hex);
    defer tx.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 3), tx.inputs.len);
    for (tx.inputs, [_]u8{ 0xaa, 0xbb, 0xcc }, [_][]const u8{ "\x51", "\x51\x51", "" }, 0..) |in, txid_byte, unlock, i| {
        try std.testing.expectEqual(txid_byte, in.previous_outpoint.txid.bytes[0]);
        try std.testing.expectEqual(@as(u32, @intCast(i)), in.previous_outpoint.index);
        try std.testing.expectEqualSlices(u8, unlock, in.unlocking_script.bytes);
    }

    // 10 + inputs (42 + 43 + 148) + outputs (10 + 10 + 34) = 297 bytes, so 297
    // satoshis at 1000 sat/KB; 8000 - 2500 - 3 - 297 = 5200.
    var p2pkh: [25]u8 = undefined;
    _ = try std.fmt.hexToBytes(&p2pkh, change_script);
    try std.testing.expectEqual(@as(i64, 5200), result.change_amount);
    try std.testing.expectEqual(@as(usize, 3), tx.outputs.len);
    for (tx.outputs, [_]i64{ 2500, 3, 5200 }, [_][]const u8{ "\x52", "\x6a", &p2pkh }) |out, sats, script| {
        try std.testing.expectEqual(sats, out.satoshis);
        try std.testing.expectEqualSlices(u8, script, out.locking_script.bytes);
    }
}

// F-0392: a pubkey hash given as the change address pays the same change
// output as the Base58Check address of that hash (the secp256k1 generator's).
// It used to fail with a Base58 error, so a call given such a change address
// was refused whenever it had change to return.
//
// Does NOT prove: that the change is spendable (no script runs here), or
// anything about call()'s own `_changePKH` argument.
test "buildCallTransaction accepts a pubkey hash as the change address (F-0392)" {
    const allocator = std.testing.allocator;
    const contract_utxo = types.UTXO{
        .txid = "aa" ** 32,
        .output_index = 0,
        .satoshis = 1000,
        .script = "5100",
    };
    const pkh = "751e76e8199196d454941c45d1b3a323f1433bd6";

    var from_pkh = try buildCallTransaction(allocator, contract_utxo, "51", "", 0, pkh, &.{}, 100, null);
    defer from_pkh.deinit(allocator);
    try std.testing.expect(from_pkh.change_amount > 0);
    try std.testing.expect(std.mem.indexOf(u8, from_pkh.tx_hex, "76a914" ++ pkh ++ "88ac") != null);

    var from_address = try buildCallTransaction(allocator, contract_utxo, "51", "", 0, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH", &.{}, 100, null);
    defer from_address.deinit(allocator);
    try std.testing.expectEqualStrings(from_address.tx_hex, from_pkh.tx_hex);
}

test "buildCallTransaction locktime override appears in tx (issue #40)" {
    const allocator = std.testing.allocator;

    const contract_utxo = types.UTXO{
        .txid = "aa" ** 32,
        .output_index = 0,
        .satoshis = 1000,
        .script = "5100",
    };

    // Caller-supplied non-zero locktime must appear in the tx's nLockTime
    // (the last 4 bytes / 8 hex chars of the serialized tx).
    const opts = CallBuildOptions{ .locktime = 800_000 };
    var result = try buildCallTransaction(
        allocator,
        contract_utxo,
        "51",
        "",
        0,
        null,
        &.{},
        100,
        &opts,
    );
    defer result.deinit(allocator);

    const tail = result.tx_hex[result.tx_hex.len - 8 ..];
    // 800000 = 0x000C3500 → little-endian hex "00350c00"
    try std.testing.expectEqualStrings("00350c00", tail);
}

test "buildCallTransaction locktime defaults to zero (issue #40)" {
    const allocator = std.testing.allocator;

    const contract_utxo = types.UTXO{
        .txid = "aa" ** 32,
        .output_index = 0,
        .satoshis = 1000,
        .script = "5100",
    };

    // Default (unset) must still write 0 — back-compatible.
    const opts = CallBuildOptions{};
    var result = try buildCallTransaction(
        allocator,
        contract_utxo,
        "51",
        "",
        0,
        null,
        &.{},
        100,
        &opts,
    );
    defer result.deinit(allocator);

    const tail = result.tx_hex[result.tx_hex.len - 8 ..];
    try std.testing.expectEqualStrings("00000000", tail);
}

test "resolveInputSequence defaults to non-final when locktime set (issue #131)" {
    // Explicit override always wins.
    try std.testing.expectEqual(@as(u32, 0x12345678), resolveInputSequence(0, 0x12345678));
    try std.testing.expectEqual(@as(u32, 0x12345678), resolveInputSequence(800_000, 0x12345678));
    // No override, non-zero locktime → 0xfffffffe (non-final, consensus-enforced).
    try std.testing.expectEqual(@as(u32, 0xfffffffe), resolveInputSequence(800_000, null));
    // No override, zero locktime → 0xffffffff (final, legacy).
    try std.testing.expectEqual(@as(u32, 0xffffffff), resolveInputSequence(0, null));
}

test "buildCallTransaction writes non-final input sequence when locktime set (issue #131)" {
    const allocator = std.testing.allocator;

    const contract_utxo = types.UTXO{
        .txid = "aa" ** 32,
        .output_index = 0,
        .satoshis = 1000,
        .script = "5100",
    };

    // Raw tx layout for a single input with a 1-byte unlocking script "51":
    //   version(4) | in_count(1) | txid(32) | index(4) | scriptlen(1) | script(1)
    //   | sequence(4) ...
    // So nSequence occupies hex chars [86..94).
    const seq_off = (4 + 1 + 32 + 4 + 1 + 1) * 2;

    // Non-zero locktime, no explicit sequence → 0xfffffffe (LE "feffffff").
    {
        const opts = CallBuildOptions{ .locktime = 800_000 };
        var result = try buildCallTransaction(allocator, contract_utxo, "51", "", 0, null, &.{}, 100, &opts);
        defer result.deinit(allocator);
        try std.testing.expectEqualStrings("feffffff", result.tx_hex[seq_off .. seq_off + 8]);
    }

    // No locktime → 0xffffffff (LE "ffffffff"), legacy.
    {
        const opts = CallBuildOptions{};
        var result = try buildCallTransaction(allocator, contract_utxo, "51", "", 0, null, &.{}, 100, &opts);
        defer result.deinit(allocator);
        try std.testing.expectEqualStrings("ffffffff", result.tx_hex[seq_off .. seq_off + 8]);
    }

    // Explicit sequence override wins even without a locktime.
    {
        const opts = CallBuildOptions{ .sequence = 0xfffffffd };
        var result = try buildCallTransaction(allocator, contract_utxo, "51", "", 0, null, &.{}, 100, &opts);
        defer result.deinit(allocator);
        try std.testing.expectEqualStrings("fdffffff", result.tx_hex[seq_off .. seq_off + 8]);
    }
}

test "estimateCallFee mirrors TS semantics" {
    // No continuation outputs, no change, no extra inputs
    const fee0 = estimateCallFee(1, &.{}, 0, false, 100);
    try std.testing.expect(fee0 > 0);

    // Adding an extra P2PKH input raises the fee
    const fee1 = estimateCallFee(1, &.{}, 1, false, 100);
    try std.testing.expect(fee1 > fee0);

    // Adding a continuation output raises the fee
    const fee2 = estimateCallFee(1, &.{100}, 0, false, 100);
    try std.testing.expect(fee2 > fee0);

    // Adding change output raises the fee
    const fee3 = estimateCallFee(1, &.{}, 0, true, 100);
    try std.testing.expect(fee3 > fee0);

    // Fee rate 0 is a rate of its own
    const fee4 = estimateCallFee(1, &.{}, 0, false, 0);
    try std.testing.expectEqual(@as(i64, 0), fee4);
}

// E2E: deploy → broadcast via MockProvider → consume deploy output in a call tx.
// Uses a trivial stateful-like locking script (OP_1) and a trivial unlock (OP_1)
// to exercise the plumbing end-to-end without needing full compiler output here.
test "deploy->broadcast->call lifecycle via MockProvider" {
    const allocator = std.testing.allocator;

    // Set up MockProvider with a funding UTXO for "deployer" address.
    var mock = provider_mod.MockProvider.init(allocator, "testnet");
    defer mock.deinit();

    const fund_utxo = types.UTXO{
        .txid = "bb" ** 32,
        .output_index = 0,
        .satoshis = 100_000,
        .script = "76a914" ++ ("11" ** 20) ++ "88ac",
    };
    try mock.addUtxo("deployer", fund_utxo);

    var prov = mock.provider();
    const utxos = try prov.getUtxos(allocator, "deployer");
    defer {
        for (utxos) |*u| {
            var mu = u.*;
            mu.deinit(allocator);
        }
        allocator.free(utxos);
    }
    try std.testing.expect(utxos.len >= 1);

    // Build deploy tx that creates a contract output with locking script "51" (OP_1).
    const contract_script_hex = "51";
    var deploy_res = try deploy_mod.buildDeployTransaction(
        allocator,
        contract_script_hex,
        utxos,
        1000,
        "1BitcoinEaterAddressDontSendf59kuE",
        100,
    );
    defer deploy_res.deinit(allocator);

    try std.testing.expect(deploy_res.tx_hex.len > 0);
    try std.testing.expectEqual(@as(usize, 1), deploy_res.input_count);

    // "Broadcast" via MockProvider — returns a fake txid and stores the raw tx.
    const deploy_txid = try prov.broadcast(allocator, deploy_res.tx_hex);
    defer allocator.free(deploy_txid);
    try std.testing.expectEqual(@as(usize, 64), deploy_txid.len);

    // Provider should recall the raw tx by txid.
    const recalled = try prov.getRawTransaction(allocator, deploy_txid);
    defer allocator.free(recalled);
    try std.testing.expectEqualStrings(deploy_res.tx_hex, recalled);

    // Build a call tx that consumes the deploy output (index 0).
    const deploy_outpoint = types.UTXO{
        .txid = deploy_txid,
        .output_index = 0,
        .satoshis = 1000,
        .script = contract_script_hex,
    };

    var call_res = try buildCallTransaction(
        allocator,
        deploy_outpoint,
        "51", // unlocking: OP_1
        "", // stateless call — no continuation
        0,
        null,
        &.{},
        100,
        null,
    );
    defer call_res.deinit(allocator);

    try std.testing.expect(call_res.tx_hex.len > 0);
    try std.testing.expectEqual(@as(usize, 1), call_res.input_count);

    // The call tx must reference the deploy txid in its first input.
    // Raw tx layout: version(4) | input_count varint | input0{ prev_txid(32 LE) prev_idx(4) script_varint script sequence(4) } ...
    // We check the hex string contains the prev txid bytes in little-endian.
    // deploy_txid is display order (big-endian); the serialized tx has it LE-reversed.
    var le_txid_buf: [64]u8 = undefined;
    for (0..32) |i| {
        le_txid_buf[i * 2] = deploy_txid[(31 - i) * 2];
        le_txid_buf[i * 2 + 1] = deploy_txid[(31 - i) * 2 + 1];
    }
    const le_txid: []const u8 = le_txid_buf[0..];
    try std.testing.expect(std.mem.indexOf(u8, call_res.tx_hex, le_txid) != null);

    // And it should contain the OP_1 unlocking script push (after the script-len varint 0x01).
    try std.testing.expect(std.mem.indexOf(u8, call_res.tx_hex, "0151") != null);
}
