//! Typed SDK errors + DoS-bound constants for the Zig SDK.
//!
//! `MAX_SCRIPT_BYTES` mirrors `InputLimits.MAX_SCRIPT_BYTES` (4 MiB) from
//! the TS schema package. Any locking script larger than this is rejected
//! at SDK entry points (deploy / call / Provider.getUtxos /
//! Provider.getContractUtxo) BEFORE any signing or broadcast work runs.
//! Largest legitimate script measured is `p384-wallet` at ~1.87 MB;
//! 4 MiB gives ~2× headroom.

/// Mirrors InputLimits.MAX_SCRIPT_BYTES in the TypeScript schema package.
pub const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;

/// Distinct typed error for DoS-bound script size rejection. Lives in its
/// own error set so callers can distinguish it from generic CallFailed /
/// DeployFailed buckets.
pub const ScriptSizeError = error{ScriptSizeExceeded};

/// Last-recorded ScriptSizeExceeded context, populated by
/// `assertScriptHexUnderLimit`. Zig errors don't carry payloads, so tests
/// (and callers that want a structured message) read this side channel.
/// Single-threaded SDK usage assumed (matches the TS / Go / Python tiers).
pub var last_error: ?LastError = null;

pub const LastError = struct {
    limit: usize,
    actual: usize,
    context_buf: [256]u8,
    context_len: usize,

    pub fn contextSlice(self: *const LastError) []const u8 {
        return self.context_buf[0..self.context_len];
    }
};

/// Assert that a hex-encoded script is at or under `limit` bytes. Records
/// limit / actual / context into `last_error` and returns
/// `error.ScriptSizeExceeded` on violation. No allocation: the context
/// string is truncated into a fixed-size buffer.
pub fn assertScriptHexUnderLimit(
    script_hex: []const u8,
    limit: usize,
    context: []const u8,
) ScriptSizeError!void {
    // hex string is 2 chars per byte; tolerate odd-length defensively.
    const actual_bytes = (script_hex.len + 1) / 2;
    if (actual_bytes > limit) {
        var rec = LastError{
            .limit = limit,
            .actual = actual_bytes,
            .context_buf = undefined,
            .context_len = 0,
        };
        const copy_len = @min(context.len, rec.context_buf.len);
        @memcpy(rec.context_buf[0..copy_len], context[0..copy_len]);
        rec.context_len = copy_len;
        last_error = rec;
        return error.ScriptSizeExceeded;
    }
}

/// F-1730: like `std.fmt.bufPrint`, but text that does not fit is cut and ends
/// in "...". It used to be replaced by an empty message.
fn printTruncated(buf: []u8, comptime fmt: []const u8, args: anytype) []u8 {
    var w = @import("std").Io.Writer.fixed(buf);
    w.print(fmt, args) catch {
        w.end = @min(w.end, buf.len - 3);
        w.writeAll("...") catch unreachable;
    };
    return w.buffered();
}

/// N-426: a stateful call whose `change_address` is not the key the
/// covenant's `_changePKH` enforces (hash160 of `change_pub_key`, or of the
/// signer's key when unset) builds a spend the network rejects. Refused before
/// any signing or broadcast. Zig errors carry no payload, so the shared
/// cross-SDK message (byte-identical in all seven SDKs,
/// conformance/sdk-call/n426-change-address-guard.json) is stashed in
/// `last_change_address_error`.
pub const ChangeAddressError = error{ChangeAddressMismatch};

pub var last_change_address_error: ?LastChangeAddressError = null;

pub const LastChangeAddressError = struct {
    message_buf: [512]u8,
    message_len: usize,

    pub fn messageSlice(self: *const LastChangeAddressError) []const u8 {
        return self.message_buf[0..self.message_len];
    }
};

pub fn raiseChangeAddressMismatch(change_address: []const u8) ChangeAddressError {
    var rec = LastChangeAddressError{ .message_buf = undefined, .message_len = 0 };
    const msg = printTruncated(
        &rec.message_buf,
        "changeAddress {s} does not match the change key the covenant enforces " ++
            "(hash160 of changePubKey, or of the signer's key when changePubKey is unset); " ++
            "pass changePubKey for that address",
        .{change_address},
    );
    rec.message_len = msg.len;
    last_change_address_error = rec;
    return error.ChangeAddressMismatch;
}

/// F-0071: a terminal call would pay more than `sdk_call.terminalFeeBound` as
/// miner fee. The numbers are stashed in `last_terminal_fee_error`.
pub const TerminalFeeError = error{TerminalFeeTooHigh};

pub var last_terminal_fee_error: ?LastTerminalFeeError = null;

pub const LastTerminalFeeError = struct {
    fee_satoshis: i128,
    limit_satoshis: i64,
    tx_size_bytes: usize,
};

pub fn raiseTerminalFeeTooHigh(fee: i128, limit: i64, tx_size_bytes: usize) TerminalFeeError {
    last_terminal_fee_error = .{ .fee_satoshis = fee, .limit_satoshis = limit, .tx_size_bytes = tx_size_bytes };
    return error.TerminalFeeTooHigh;
}

/// Distinct typed error returned when a method call requires a caller-supplied
/// intent-intrinsic witness value (auto-injected `_prevOutScript_<i>` or
/// `_serialisedOutputs`) that has not been set on the `RunarContract`.
///
/// Auto-injected witness params come from the compiler when a contract method
/// uses `extractPrevOutputScript(i)` or `requireOutputP2PKH(...)`. Callers
/// must supply concrete bytes for each via `RunarContract.setPrevOutScript`
/// and `RunarContract.setSerialisedOutputs` before invoking the method.
pub const WitnessValueError = error{WitnessValueMissing};

/// Last-recorded WitnessValueMissing diagnostic. Same single-threaded-SDK
/// rationale as `last_error` above — Zig errors don't carry payloads, so we
/// stash the structured info in a side channel for tests / callers that need
/// to report which param was missing.
pub var last_witness_error: ?LastWitnessError = null;

pub const LastWitnessError = struct {
    param_name_buf: [128]u8,
    param_name_len: usize,
    method_name_buf: [128]u8,
    method_name_len: usize,
    contract_name_buf: [128]u8,
    contract_name_len: usize,

    pub fn paramName(self: *const LastWitnessError) []const u8 {
        return self.param_name_buf[0..self.param_name_len];
    }
    pub fn methodName(self: *const LastWitnessError) []const u8 {
        return self.method_name_buf[0..self.method_name_len];
    }
    pub fn contractName(self: *const LastWitnessError) []const u8 {
        return self.contract_name_buf[0..self.contract_name_len];
    }
};

/// Record a `WitnessValueMissing` diagnostic into `last_witness_error` and
/// return the typed error. No allocation; string fields are truncated into
/// fixed buffers.
pub fn raiseWitnessValueMissing(
    param_name: []const u8,
    method_name: []const u8,
    contract_name: []const u8,
) WitnessValueError {
    var rec = LastWitnessError{
        .param_name_buf = undefined,
        .param_name_len = 0,
        .method_name_buf = undefined,
        .method_name_len = 0,
        .contract_name_buf = undefined,
        .contract_name_len = 0,
    };
    const p = @min(param_name.len, rec.param_name_buf.len);
    @memcpy(rec.param_name_buf[0..p], param_name[0..p]);
    rec.param_name_len = p;
    const m = @min(method_name.len, rec.method_name_buf.len);
    @memcpy(rec.method_name_buf[0..m], method_name[0..m]);
    rec.method_name_len = m;
    const c = @min(contract_name.len, rec.contract_name_buf.len);
    @memcpy(rec.contract_name_buf[0..c], contract_name[0..c]);
    rec.contract_name_len = c;
    last_witness_error = rec;
    return error.WitnessValueMissing;
}

// ---------------------------------------------------------------------------
// R-062 / CL-BUG-105 — deploy-time gate on unsound builtins
// ---------------------------------------------------------------------------
//
// The compiler refuses to emit a script reaching `verifySP1FRI` unless the
// author wrote `@acknowledgeUnsoundSP1FriVerifier` or the invoker passed
// `--acknowledge-unsound-sp1-fri` (R-012). That acknowledgement stopped at
// whoever ran the compiler: the artifact handed on afterwards looked like any
// other, carried no marker of the gap, and every SDK funded it in silence.
// F-007 removed both escape hatches: the compiler now refuses verifySP1FRI
// outright, so this gate only matters for artifacts from older compilers.
//
// The compiler now stamps `unsoundPrimitives` into the artifact; this is the
// SDK half. Deploy only, deliberately — spending an already-deployed contract
// is how funds are RECOVERED from one.

/// Distinct typed error for an unacknowledged unsound primitive.
pub const UnsoundPrimitiveError = error{UnsoundPrimitiveNotAcknowledged};

/// Last-recorded unacknowledged primitive, for the same reason as
/// `last_error` above: Zig errors carry no payload.
pub var last_unsound: ?LastUnsound = null;

pub const LastUnsound = struct {
    primitive_buf: [64]u8,
    primitive_len: usize,
    context_buf: [256]u8,
    context_len: usize,

    pub fn primitiveSlice(self: *const LastUnsound) []const u8 {
        return self.primitive_buf[0..self.primitive_len];
    }
    pub fn contextSlice(self: *const LastUnsound) []const u8 {
        return self.context_buf[0..self.context_len];
    }
};

/// Return `error.UnsoundPrimitiveNotAcknowledged` unless every primitive in
/// `declared` appears in `acknowledged`. Records the FIRST unacknowledged one
/// plus the call-site context into `last_unsound`.
pub fn assertUnsoundPrimitivesAcknowledged(
    declared: []const []const u8,
    acknowledged: []const []const u8,
    context: []const u8,
) UnsoundPrimitiveError!void {
    const std = @import("std");
    for (declared) |p| {
        var found = false;
        for (acknowledged) |a| {
            if (std.mem.eql(u8, a, p)) {
                found = true;
                break;
            }
        }
        if (found) continue;

        var rec = LastUnsound{
            .primitive_buf = undefined,
            .primitive_len = 0,
            .context_buf = undefined,
            .context_len = 0,
        };
        const plen = @min(p.len, rec.primitive_buf.len);
        @memcpy(rec.primitive_buf[0..plen], p[0..plen]);
        rec.primitive_len = plen;
        const clen = @min(context.len, rec.context_buf.len);
        @memcpy(rec.context_buf[0..clen], context[0..clen]);
        rec.context_len = clen;
        last_unsound = rec;
        return error.UnsoundPrimitiveNotAcknowledged;
    }
}

/// Distinct typed error returned when a 1sat-ordinals inscription envelope
/// would break the contract's own `SIZE(_codePart)` pin (N-043).
///
/// A stateful contract with a variable-length state section carries an equality
/// pin on the deployed code-part length, and the envelope lands INSIDE the code
/// part. The compiler bakes that number before any inscription exists, so
/// attaching one makes the pinned length and the real one differ by the
/// envelope's size and every honest spend aborts at OP_VERIFY -- with the funds
/// already committed.
pub const CodePartPinError = error{CodePartLengthPinViolated};

/// Last-recorded `CodePartLengthPinViolated` diagnostic. Same single-threaded-
/// SDK rationale as `last_error` above -- Zig errors don't carry payloads, so
/// the structured reason lives in a side channel for tests / callers that need
/// to report which pin was violated and by how much.
pub var last_codepart_pin_error: ?LastCodePartPinError = null;

pub const LastCodePartPinError = struct {
    /// The value the compiler baked into the equality pin.
    pinned: usize,
    /// The byte length of the code part the contract actually produces.
    actual: usize,
    contract_name_buf: [128]u8,
    contract_name_len: usize,

    pub fn contractName(self: *const LastCodePartPinError) []const u8 {
        return self.contract_name_buf[0..self.contract_name_len];
    }
};

/// Record a `CodePartLengthPinViolated` diagnostic into
/// `last_codepart_pin_error` and return the typed error. No allocation; the
/// contract name is truncated into a fixed buffer.
pub fn raiseCodePartLengthPinViolated(
    pinned: usize,
    actual: usize,
    contract_name: []const u8,
) CodePartPinError {
    var rec = LastCodePartPinError{
        .pinned = pinned,
        .actual = actual,
        .contract_name_buf = undefined,
        .contract_name_len = 0,
    };
    const c = @min(contract_name.len, rec.contract_name_buf.len);
    @memcpy(rec.contract_name_buf[0..c], contract_name[0..c]);
    rec.contract_name_len = c;
    last_codepart_pin_error = rec;
    return error.CodePartLengthPinViolated;
}

// ---------------------------------------------------------------------------
// N-260 / R100 -- fail-closed refusal of WalletProvider's raw-broadcast gap
// ---------------------------------------------------------------------------
//
// `WalletProvider.broadcast` (sdk_wallet.zig) has no BRC-100 primitive that
// relays an already-built, already-signed raw transaction verbatim --
// `createAction` builds and signs a NEW action from wallet-composed outputs.
// Per user decision R100 it refuses rather than silently submit an unrelated
// action, so there is no txid to carry forward -- the refusal message is the
// only diagnostic. Zig errors carry no payload, so this is a message literal
// pointer (not a formatted/owned buffer like the other side channels above).
pub var last_broadcast_refusal: ?[]const u8 = null;

// ---------------------------------------------------------------------------
// D25 -- additional contract inputs into one SIGHASH_SINGLE continuation
// ---------------------------------------------------------------------------
//
// Same side-channel rationale as `last_error` above: Zig errors carry no
// payload, so the TS reference's refusal text is recorded here when
// `RunarContract.call` / `prepareCall` return
// `error.SingleContinuationMergeUnsupported`.
pub var last_single_merge_buf: [640]u8 = undefined;
pub var last_single_merge_len: usize = 0;

/// The recorded D25 refusal text (empty when none was recorded).
pub fn lastSingleMergeMessage() []const u8 {
    return last_single_merge_buf[0..last_single_merge_len];
}

/// Record the TS `RunarContract.call` D25 refusal text for `method_name`.
pub fn recordSingleMergeRefusal(method_name: []const u8) void {
    const s = printTruncated(
        &last_single_merge_buf,
        "RunarContract.call({s}): additionalContractInputs cannot be spent into one " ++
            "continuation by a SIGHASH_SINGLE method (the default for a contract whose continuation " ++
            "methods are all mutate-only, D25): SINGLE commits each input to its own output at its own " ++
            "index. Merge with an addOutput method instead (see FungibleToken.merge), or build each " ++
            "input's continuation with assembleMultiContractCall",
        .{method_name},
    );
    last_single_merge_len = s.len;
}

// ---------------------------------------------------------------------------
// F-0204 -- a method no single digest covers, or a separator the script lacks
// ---------------------------------------------------------------------------
//
// Same side-channel rationale as `last_error` above: `call` / `prepareCall`
// return `error.NoSingleScriptCode` or `error.CodeSeparatorNotFound`, and the
// refusal text shared by all seven SDKs is recorded here.
pub var last_script_code_buf: [512]u8 = undefined;
pub var last_script_code_len: usize = 0;

/// The recorded F-0204 refusal text (empty when none was recorded).
pub fn lastScriptCodeMessage() []const u8 {
    return last_script_code_buf[0..last_script_code_len];
}

pub fn recordNoSingleScriptCode(method_name: []const u8, param_type: []const u8) void {
    const s = printTruncated(
        &last_script_code_buf,
        "RunarContract: method '{s}' checks its {s} params against more than one part of the " ++
            "locking script (before and after an OP_CODESEPARATOR), so no single digest covers them; " ++
            "refusing to build the call (F-0204)",
        .{ method_name, param_type },
    );
    last_script_code_len = s.len;
}

pub fn recordCodeSeparatorNotFound(position: i32) void {
    const s = printTruncated(
        &last_script_code_buf,
        "RunarContract: scriptCodeParams names OP_CODESEPARATOR {d}, which the script does not have (F-0204)",
        .{position},
    );
    last_script_code_len = s.len;
}

// ---------------------------------------------------------------------------
// PQ-F1 -- wrong-length post-quantum public key at RunarContract.init
// ---------------------------------------------------------------------------
//
// Same side-channel rationale as `last_error` above: `RunarContract.init`
// returns `error.InvalidConstructorArg`, and the refusal text shared by all
// seven SDKs is recorded here.
pub var last_pq_pubkey_buf: [512]u8 = undefined;
pub var last_pq_pubkey_len: usize = 0;

/// The recorded PQ-F1 refusal text (empty when none was recorded).
pub fn lastPqPubKeyMessage() []const u8 {
    return last_pq_pubkey_buf[0..last_pq_pubkey_len];
}

/// Record the shared PQ-F1 refusal text.
pub fn recordPqPubKeyRefusal(name: []const u8, scheme: []const u8, length: usize, got: usize) void {
    const s = printTruncated(
        &last_pq_pubkey_buf,
        "RunarContract: constructor arg '{s}' is the {s} public key and must be exactly {d} bytes, got {d}. " ++
            "A locking script built from it would refuse every valid signature, so the output could never be spent (PQ-F1)",
        .{ name, scheme, length, got },
    );
    last_pq_pubkey_len = s.len;
}
