const std = @import("std");
const bsvz = @import("bsvz");
const der_mod = @import("sdk_der.zig");
const runar_builtins = @import("builtins.zig");
const state_mod = @import("sdk_state.zig");
const sdk_types = @import("sdk_types.zig");
const script_utils = @import("sdk_script_utils.zig");
const contract_mod = @import("sdk_contract.zig");
const ordinals = @import("sdk_ordinals.zig");

// ---------------------------------------------------------------------------
// ANF Interpreter — compute state transitions from ANF IR
//
// Given a compiled artifact's ANF IR, the current contract state, and
// method arguments, this interpreter walks the ANF bindings and computes
// the new state. It handles `update_prop` and `add_output` nodes to track
// state mutations, surfaces `add_data_output` and `add_raw_output` entries
// in the result envelope, and skips on-chain-only operations like
// `check_preimage`, `deserialize_state`, and `get_state_script`.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// ANF IR types (mirrors runar-ir-schema)
// ---------------------------------------------------------------------------

/// ANFProgram is the top-level ANF IR for a compiled contract.
pub const ANFProgram = struct {
    contract_name: []const u8 = "",
    properties: []ANFProperty = &.{},
    methods: []ANFMethod = &.{},
};

/// ANFProperty describes a contract property in ANF IR.
pub const ANFProperty = struct {
    name: []const u8 = "",
    type_name: []const u8 = "",
    readonly: bool = false,
    initial_value: ?ANFValue = null,
};

/// ANFMethod describes a contract method in ANF IR.
pub const ANFMethod = struct {
    name: []const u8 = "",
    params: []ANFParam = &.{},
    body: []ANFBinding = &.{},
    is_public: bool = false,
};

/// ANFParam describes a method parameter in ANF IR.
pub const ANFParam = struct {
    name: []const u8 = "",
    type_name: []const u8 = "",
};

/// ANFBinding represents a single let-binding in the ANF IR.
pub const ANFBinding = struct {
    name: []const u8 = "",
    value: ANFNode = .{ .unknown = {} },
};

/// ANFValue is a dynamically-typed value used in the interpreter environment.
pub const ANFValue = union(enum) {
    int: i64,
    boolean: bool,
    bytes: []const u8, // hex-encoded string
    /// Heterogeneous list of values. Used for `array_literal` ANF bindings
    /// and for arrays passed in via the SDK's `StateValue.array_value` API
    /// — see `stateValueToAnf` in `sdk_contract.zig`. The interpreter does
    /// not free the slice or its element-owned bytes on its own; arenas /
    /// per-call allocators owned by the caller cover the lifetime, matching
    /// how `bytes` storage is managed everywhere else in this file.
    array: []const ANFValue,
    /// N-163: a caller-supplied integer outside i64, as its decimal text
    /// (borrowed from the `StateValue.big_int`). Carried unchanged — back to
    /// state as the same `big_int`, into `verifyRabinSig` — and refused
    /// (`error.ScriptNumberError`) wherever the interpreter would have to
    /// compute with it. It used to be read as 0.
    wide: []const u8,
    none: void,
};

/// ANFNode represents the different kinds of ANF IR nodes.
pub const ANFNode = union(enum) {
    load_param: struct { name: []const u8 = "" },
    load_prop: struct { name: []const u8 = "" },
    load_const: struct { value: ANFValue = .{ .none = {} } },
    bin_op: struct {
        op: []const u8 = "",
        left: []const u8 = "",
        right: []const u8 = "",
        result_type: []const u8 = "",
    },
    unary_op: struct {
        op: []const u8 = "",
        operand: []const u8 = "",
        result_type: []const u8 = "",
    },
    call: struct {
        func: []const u8 = "",
        args: []const []const u8 = &.{},
    },
    method_call: struct {
        method: []const u8 = "",
        args: []const []const u8 = &.{},
    },
    if_node: struct {
        cond: []const u8 = "",
        then_branch: []ANFBinding = &.{},
        else_branch: []ANFBinding = &.{},
    },
    loop_node: struct {
        count: usize = 0,
        iter_var: []const u8 = "",
        body: []ANFBinding = &.{},
        // Iteration `i` binds `iter_var = start + i*step` (issue #121). Older
        // ANF payloads without start/step describe zero-start counting-up loops.
        start: i64 = 0,
        step: i64 = 1,
    },
    assert_node: struct {
        // Reference to the binding holding the predicate value. Used by
        // strict-mode evaluation to enforce the predicate; lenient mode
        // ignores it (and earlier ANF emitters didn't always populate it,
        // so the strict path also tolerates an empty ref by treating the
        // most recent binding as the predicate via `strict_ctx`).
        value: []const u8 = "",
        // Marker: `true` only on the compiler-emitted
        // `assert(hash256(continuationOutputs) === extractOutputHash(
        // preimage))` (see `compilers/zig/src/passes/anf_lower.zig`).
        // Strict-mode SDK execution skips this assert via the marker
        // instead of structural heuristics that misfire on developer
        // covenant asserts whose IR shape is identical.
        is_auto_injected_state_check: bool = false,
    },
    update_prop: struct {
        name: []const u8 = "",
        value: []const u8 = "",
    },
    add_output: struct {
        // Reference to the binding holding the state continuation's satoshis
        // operand. Recorded in the source-ordered output list (finding G1) so
        // the SDK call path can emit the continuation at the right index and
        // sync the OP_PUSH_TX preimage's new-amount to it.
        satoshis: []const u8 = "",
        state_values: []const []const u8 = &.{},
    },
    // On-chain-only operations — skip in simulation
    check_preimage: CheckPreimage,
    deserialize_state: struct { preimage: []const u8 = "" },
    get_state_script: struct {},
    add_raw_output: struct {
        satoshis: []const u8 = "",
        script_bytes: []const u8 = "",
    },
    add_data_output: struct {
        satoshis: []const u8 = "",
        script_bytes: []const u8 = "",
    },
    /// `array_literal` collects the values of `elements` (binding refs in the
    /// current env) into an `ANFValue.array`. Used by `checkMultiSig` and any
    /// future built-in that takes a list of bytes-shaped args.
    array_literal: struct {
        elements: []const []const u8 = &.{},
    },
    /// F-0161: an opaque `asm` span. Only `out_arity` matters off-chain: 0 is
    /// a check that produces no value; anything else (or a malformed arity,
    /// null) has a result this interpreter cannot compute.
    raw_script: struct { out_arity: ?i64 = null },
    unknown: void,
};

pub const InterpreterError = error{
    MethodNotFound,
    OutOfMemory,
};

/// Errors `executeStrict` can return on top of the lenient ones. `AssertionFailure`
/// is raised on the first `assert(predicate)` (or `call(assert, x)`) whose
/// predicate evaluates to a falsy value. Crypto built-ins (`checkSig`,
/// `checkMultiSig`, `checkPreimage`) still mock-return `true` even in strict
/// mode — strict only enforces explicit `assert(...)` predicates. Use this
/// before broadcasting a transaction to surface guard failures off-chain
/// instead of relying on a node rejection.
pub const StrictError = error{
    MethodNotFound,
    OutOfMemory,
    AssertionFailure,
    /// An ANF binding referenced an auto-injected witness param
    /// (`_prevOutScript_<idx>` or `_serialisedOutputs`) but the caller did
    /// not bind it via `MockEnv.setPrevOutScript` / `setSerialisedOutputs`.
    /// Mirrors the TS interpreter's "requires witness bytes" error.
    MissingWitness,
    /// A bigint `& | ^` was applied to operands whose minimal script-number
    /// encodings differ in length, or a `<< >>` used a negative shift count,
    /// or a math builtin hit an input its script aborts on (F-134: zero
    /// divisor, `pow` exponent outside 0..32, `sqrt` of a negative).
    /// On-chain OP_AND/OP_OR/OP_XOR/OP_LSHIFT/OP_RSHIFT abort the script in
    /// exactly these cases; the interpreter surfaces the same failure so
    /// off-chain simulation agrees with the deployed script byte-for-byte.
    /// On-chain mode also raises it where `OP_CHECKSIG` aborts on a malformed
    /// signature or public-key encoding (N-197, `checkSigEncodingError`), and
    /// where a node aborts it under NULLFAIL on a non-empty signature that
    /// does not verify (N-198), and where `OP_CHECKMULTISIG` aborts or a node
    /// applies NULLFAIL to a failing multisig (N-259).
    ScriptNumberError,
    /// F-0161 (TS F-145): the ANF reached a construct this interpreter does
    /// not model -- an unknown ANF kind (or `raw_script` with out_arity >= 1),
    /// an unknown builtin, an unknown binary / unary operator, or a
    /// `method_call` naming no private method. It used to evaluate to a
    /// fabricated value (none / 0 / "" / the operand / 32 zero bytes), so a
    /// state field or output derived from it was silently wrong.
    NotModelled,
};

/// Context for strict-mode evaluation. Carries the public method name being
/// executed plus the binding name of the most recent ANF binding so a failing
/// assert can be reported with both. `last_binding_name` is mutated as
/// `evalBindings` walks the body so error reports always reference the
/// failing binding.
///
/// When `real_crypto` is non-null, crypto built-ins (`checkSig`,
/// `checkMultiSig`, `checkPreimage`) verify against the supplied 32-byte
/// sighash instead of mock-returning `true`. See `executeOnChainAuthoritative`.
/// A `check_preimage` node: the sighash type its script appends to the signature,
/// and whether the method has `@bindingVariant all`.
const CheckPreimage = struct {
    preimage: []const u8 = "",
    sighash_flag: u8 = 0x41,
    binding_variant_all: bool = false,
};

const StrictCtx = struct {
    method_name: []const u8,
    last_binding_name: []const u8 = "<anonymous>",
    /// See `AssertionFailureInfo.reason`.
    refusal: []const u8 = "",
    real_crypto: ?*const RealCryptoCtx = null,
    /// The argument (hex) whose hash256 is the sighash, once `bindPreimage` has
    /// checked its scriptCode.
    preimage: ?[]const u8 = null,
    /// A `checkPreimage` of that argument has passed in this run.
    preimage_checked: bool = false,
    /// A non-empty signature has been checked in this run.
    signed: bool = false,
    /// F-164 (round 2): set by `evalBindings` immediately before evaluating
    /// EACH binding — true only when that specific binding is one of the
    /// two auto-injected prologue asserts (checkPreimage's assert + the
    /// sighash-type assert), detected structurally (see
    /// `detectAutoInjectedPrologue`) on the CURRENT `bindings` slice. Reset
    /// every iteration, so a nested if/loop body's own (unrelated) walk
    /// never sees a stale value from an outer scope. Left false whenever
    /// `real_crypto` is non-null, so `executeOnChainAuthoritative` keeps
    /// enforcing both for real.
    mock_this_prologue_assert: bool = false,
};

/// Bag of optional contexts threaded through evaluation. Kept as a
/// pointer-bag struct so we don't grow the signature of every helper.
const EvalCtx = struct {
    strict: ?*StrictCtx = null,
    mock_env: ?*const MockEnv = null,
    /// Per-binding raw stack bytes for numeric byte-array-op results
    /// (`& | ^ << >> ~`). Keyed by the producing binding's name; lets a
    /// CHAINED op read the real (possibly NON-minimal) byte length of a prior
    /// op's result instead of re-minimizing its numeric value. A shift/bitwise
    /// result can be non-minimal on-chain (e.g. `2 << 8` leaves a 1-byte
    /// `0x00`, not the empty encoding of 0); feeding it to a length-sensitive
    /// `& | ^`/shift must see that real length to agree with the deployed
    /// script byte-for-byte. `env` stays pure (decoded i64 values) so state
    /// serialization is unaffected. Mirrors the `scriptBytes` side-map in
    /// packages/runar-sdk/src/anf-interpreter.ts. Backed by the interpretation
    /// arena (freed at arena.deinit); each private-method body gets its OWN map,
    /// seeded with its arguments' bytes (see evalMethodCall), matching the TS
    /// reference.
    script_bytes: *std.StringHashMap([]const u8),
    /// Source-ordered state-class outputs (state continuation + raw), finding
    /// G1. Appended to in the `add_output` / `add_raw_output` arms and shared
    /// across every recursive walk site (if / loop / private method_call) so a
    /// method that interleaves `this.addOutput(...)` and
    /// `this.addRawOutput(...)` records them in source order — the same order
    /// the compiler folds into the covenant `hashOutputs`. Arena-backed during
    /// interpretation; runMethod dupes the raw scripts into the caller
    /// allocator before returning.
    ordered_outputs: *std.ArrayList(OrderedOutputEntry),
};

/// Real-crypto context for `executeOnChainAuthoritative`. The 32-byte
/// `sighash` is what `checkSig` ECDSA-verifies signatures against and what
/// `checkPreimage` requires `hash256(preimage)` to equal.
///
/// `artifact` is the artifact the ANF belongs to. It is needed when the method
/// calls `checkPreimage`, as every stateful method does: with the constructor
/// args it gives the script the preimage must carry. Without it such a call is
/// refused.
pub const RealCryptoCtx = struct {
    sighash: [32]u8,
    artifact: ?*sdk_types.RunarArtifact = null,
};

/// Mock environment for intent-covenant intrinsics (BSVM Phase 13).
///
/// Mirrors the TS reference at
/// `packages/runar-testing/src/interpreter/interpreter.ts` — its
/// `_witnessBytes` map plus `_mockPreimage` / `_mockPreimageBytes` shims —
/// for the Zig ANF interpreter.
///
/// ANF lowering desugars `extractPrevOutputScript(idx, ...)` /
/// `requireOutputP2PKH(...)` / `currentBlockHeight()` into ANF chains that
/// load auto-injected method params (`_prevOutScript_<idx>`,
/// `_serialisedOutputs`) and call primitive intrinsics (`hash256`,
/// `substr`, `cat`, `num2bin`, `extractLocktime`, `extractOutputHash`,
/// `bin_op`, `assert`). The Zig interpreter walks that lowered ANF;
/// `MockEnv` lets callers supply the auto-injected witness bytes (via
/// setters) and override the preimage fields the desugar reads.
///
/// Ownership: `setPrevOutScript` / `setSerialisedOutputs` borrow the
/// caller-supplied hex slice — the caller must keep it alive for the
/// duration of any `execute*WithMockEnv` call. `MockEnv` does NOT dupe.
/// Call `deinit` after use to free the witness-name map (the bytes
/// themselves are caller-owned). `output_hash_hex` /
/// `hash_prevouts_hex` / `hash_sequence_hex` are also borrows.
pub const MockEnv = struct {
    /// Witness bytes keyed by the ANF-level synthetic name
    /// (`_prevOutScript_<idx>`, `_serialisedOutputs`). Hex-encoded slices,
    /// matching the rest of the Zig interpreter's `ANFValue.bytes` convention.
    witness_bytes: std.StringHashMap([]const u8),

    /// Preimage scalar fields surfaced by `extractLocktime` /
    /// `extractAmount` / `extractVersion` / `extractSequence`. Defaults
    /// mirror the TS reference: locktime=0, amount=10000, version=1,
    /// sequence=0xfffffffe.
    locktime: i64 = 0,
    amount: i64 = 10000,
    version: i64 = 1,
    sequence: i64 = 0xfffffffe,

    /// Preimage byte fields surfaced by `extractOutputHash` /
    /// `extractHashPrevouts` / `extractHashSequence`. Hex-encoded; null
    /// falls back to the legacy stub ("00" * 32).
    output_hash_hex: ?[]const u8 = null,
    hash_prevouts_hex: ?[]const u8 = null,
    hash_sequence_hex: ?[]const u8 = null,
    /// D12 D2: the spent outpoint (txid LE || vout u32 LE, 36 bytes hex)
    /// surfaced by `extractOutpoint`; null falls back to 36 zero bytes.
    outpoint_hex: ?[]const u8 = null,

    /// R67: the contract's own real codePart (post-OP_CODESEPARATOR,
    /// CompactSize-prefixed exactly as the BIP-143 preimage carries it),
    /// surfaced by `extractScriptCode`. Hex-encoded; null falls back to the
    /// historical empty-string dummy (not the 32-zero-byte stub the other
    /// preimage byte fields use — `extractScriptCode`'s dummy has always
    /// been `""`, matching every other tier).
    script_code_hex: ?[]const u8 = null,

    /// Caller-supplied allocator used to allocate the witness-name keys
    /// (the bytes themselves are caller-owned). Same allocator must be
    /// used for both `init` and `deinit`.
    name_allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) MockEnv {
        return .{
            .witness_bytes = std.StringHashMap([]const u8).init(allocator),
            .name_allocator = allocator,
        };
    }

    pub fn deinit(self: *MockEnv) void {
        // Free the duped key strings allocated by setPrevOutScript.
        // setSerialisedOutputs uses a static literal so no free is needed.
        var it = self.witness_bytes.iterator();
        while (it.next()) |entry| {
            const k = entry.key_ptr.*;
            if (!std.mem.eql(u8, k, "_serialisedOutputs")) {
                self.name_allocator.free(k);
            }
        }
        self.witness_bytes.deinit();
    }

    /// Bind witness bytes for `extractPrevOutputScript(idx, ...)`. Mirrors
    /// `TestContract.setPrevOutScript(idx, bytes)` from the TS reference.
    /// `bytes_hex` is a hex-encoded slice; ownership stays with the caller.
    pub fn setPrevOutScript(self: *MockEnv, input_index: i64, bytes_hex: []const u8) !void {
        // Build the synthetic param name "_prevOutScript_<idx>".
        var buf: [64]u8 = undefined;
        const name = try std.fmt.bufPrint(&buf, "_prevOutScript_{d}", .{input_index});
        const owned = try self.name_allocator.dupe(u8, name);
        // If a previous binding for the same idx existed, free its key first.
        if (self.witness_bytes.fetchRemove(owned)) |old| {
            self.name_allocator.free(old.key);
        }
        try self.witness_bytes.put(owned, bytes_hex);
    }

    /// Bind serialised-outputs witness bytes for `requireOutputP2PKH(...)`.
    /// Mirrors `TestContract.setSerialisedOutputs(bytes)`. `bytes_hex` is
    /// caller-owned.
    pub fn setSerialisedOutputs(self: *MockEnv, bytes_hex: []const u8) !void {
        try self.witness_bytes.put("_serialisedOutputs", bytes_hex);
    }

    /// Override preimage byte fields. Mirrors
    /// `TestContract.setMockPreimageBytes({ outputHash: ... })`.
    pub fn setMockPreimageBytes(self: *MockEnv, output_hash_hex: ?[]const u8) void {
        self.output_hash_hex = output_hash_hex;
    }

    /// Override preimage scalar fields. Mirrors
    /// `TestContract.setMockPreimage({ locktime, amount, version, sequence })`.
    pub fn setMockPreimage(self: *MockEnv, opts: struct {
        locktime: ?i64 = null,
        amount: ?i64 = null,
        version: ?i64 = null,
        sequence: ?i64 = null,
    }) void {
        if (opts.locktime) |v| self.locktime = v;
        if (opts.amount) |v| self.amount = v;
        if (opts.version) |v| self.version = v;
        if (opts.sequence) |v| self.sequence = v;
    }
};

/// Sentinel value for "no result" / undefined.
const anf_none: ANFValue = .{ .none = {} };

/// A data output resolved from `this.addDataOutput(...)` in the method body.
/// Caller owns the `script` slice (allocated from the caller's allocator).
pub const DataOutputEntry = struct {
    satoshis: i64,
    script: []u8,
};

/// Discriminates a source-ordered state-class output (finding G1).
pub const OrderedOutputKind = enum { state, raw };

/// A single state-class output in the exact SOURCE order the method body emits
/// it, capturing the interleaving of `this.addOutput(...)` (state continuation)
/// and `this.addRawOutput(...)` (caller-supplied script). The compiler folds
/// these into the continuation `hashOutputs` in this same order (see
/// `compilers/zig/src/passes/anf_lower.zig` — `add_output` and `add_raw_output`
/// share one output ref list), so a transaction builder MUST emit them in this
/// order or the on-chain state-check OP_VERIFY rejects (finding G1). `script`
/// is populated for `.raw` entries only (caller-owned dupe); `.state` entries
/// take the freshly computed continuation locking script from the caller and
/// carry an empty `script`. Data outputs (`add_data_output`) are NOT included
/// here — they are always emitted after every state-class output in their own
/// `data_outputs` list.
pub const OrderedOutputEntry = struct {
    kind: OrderedOutputKind,
    satoshis: i64,
    script: []const u8 = "",
};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Result of `computeNewStateAndDataOutputs`: the new state map, a slice
/// of data outputs (from `this.addDataOutput(...)`), and a slice of raw
/// outputs (from `this.addRawOutput(...)`). Caller owns all three.
///
/// Raw outputs carry caller-supplied locking-script bytes that the
/// simulator does not introspect — they are surfaced verbatim so an
/// off-chain transaction builder can splice them in at the correct index.
/// Entries appear in declaration order, after the state output and after
/// `data_outputs`. Each entry's `script` is duped into the caller
/// allocator (same lifetime semantics as `data_outputs`).
pub const NewStateResult = struct {
    state: std.StringHashMap(ANFValue),
    data_outputs: []DataOutputEntry,
    raw_outputs: []DataOutputEntry,
    /// State-class outputs (state continuation + raw) in SOURCE order
    /// (finding G1). Each `.raw` entry's `script` is duped into the caller
    /// allocator (same lifetime as `data_outputs`); `.state` entries carry an
    /// empty `script`. Caller owns the slice.
    outputs: []OrderedOutputEntry,
};

/// Compute the new state after executing a contract method.
///
/// Returns a map from property name to new value. Caller owns the map.
pub fn computeNewState(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
) !std.StringHashMap(ANFValue) {
    const result = try computeNewStateAndDataOutputs(
        allocator, anf, method_name, current_state, args, constructor_args,
    );
    // Discard data + raw + ordered outputs — free their script allocations.
    for (result.data_outputs) |d| allocator.free(d.script);
    allocator.free(result.data_outputs);
    for (result.raw_outputs) |d| allocator.free(d.script);
    allocator.free(result.raw_outputs);
    for (result.outputs) |o| if (o.kind == .raw and o.script.len > 0) allocator.free(@constCast(o.script));
    allocator.free(result.outputs);
    return result.state;
}

/// Strict-mode entry point with a `MockEnv` for intent-covenant intrinsics
/// (BSVM Phase 13). Mirrors `executeStrict` but additionally consults
/// `mock_env` for auto-injected witness params (`_prevOutScript_<idx>`,
/// `_serialisedOutputs`) and overridden preimage fields (extractLocktime,
/// extractOutputHash, etc.). If `_prevOutScript_<idx>` is referenced in the
/// ANF body and `mock_env` has no matching binding, evaluation returns
/// `error.MissingWitness` so the caller can surface a clear "call
/// setPrevOutScript(...) first" diagnostic.
pub fn executeStrictWithMockEnv(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    mock_env: *const MockEnv,
) StrictError!NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, true, null, null, mock_env);
}

/// Lenient counterpart to `executeStrictWithMockEnv`: same MockEnv plumbing
/// but skips assert enforcement (matches `computeNewState` semantics).
pub fn computeNewStateWithMockEnv(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    mock_env: *const MockEnv,
) StrictError!NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, false, null, null, mock_env);
}

/// On `error.AssertionFailure`, callers that supply
/// `executeStrictWithFailureInfo`'s `out_info` parameter can read the
/// failing method + binding name. Both fields point into the ANF program's
/// own storage (which the caller owns), so they remain valid as long as
/// the ANF stays alive.
pub const AssertionFailureInfo = struct {
    method_name: []const u8 = "",
    binding_name: []const u8 = "",
    /// F-0227: why on-chain mode refused a check it cannot reproduce, or whose
    /// reproduction disagrees with the preimage. Empty for a failed assert.
    reason: []const u8 = "",
};

/// Strict-mode counterpart to `computeNewStateAndDataOutputs`: walks the same
/// ANF body but returns `error.AssertionFailure` on the first `assert(...)`
/// whose predicate evaluates to a falsy value. Use this before broadcasting a
/// transaction to surface guard failures off-chain instead of relying on a
/// node rejection. Crypto built-ins (`checkSig`, `checkMultiSig`,
/// `checkPreimage`) still mock-return `true` — strict mode only enforces
/// explicit `assert(...)` predicates. State + data-output ownership matches
/// the lenient entry point: caller owns both the state map and the returned
/// data-output slice (including each entry's `script`).
pub fn executeStrict(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
) StrictError!NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, true, null, null, null);
}

/// Like `executeStrict` but additionally populates `out_info.method_name`
/// and `out_info.binding_name` with the failing context when
/// `error.AssertionFailure` is returned. Use this from drivers that need to
/// emit a structured assertion-failure envelope on the wire (`{error,
/// methodName, bindingName}`) for cross-tier parity. On success or any other
/// error variant `out_info` is left untouched.
pub fn executeStrictWithFailureInfo(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    out_info: *AssertionFailureInfo,
) StrictError!NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, true, null, out_info, null);
}

/// On-chain authoritative simulation: strict assert enforcement PLUS real
/// ECDSA verification (`checkSig`, `checkMultiSig`) and real SHA-256
/// preimage check (`checkPreimage`) against the supplied 32-byte BIP-143
/// sighash in `ctx`. The signature shape requires `ctx`, so callers cannot
/// invoke this entry point accidentally without supplying the cryptographic
/// inputs that verification needs.
///
/// `checkSig(sig, pk)` parses `pk` as SEC1 secp256k1 (compressed or
/// uncompressed), parses `sig` as DER (with optional trailing sighash byte
/// stripped), and calls `verifyDigest256RelaxedSec1(pk, ctx.sighash, sig)`.
/// Failure trips the enclosing `assert(...)` and returns
/// `error.AssertionFailure`.
///
/// `checkMultiSig(sigs, pks)` runs `OP_CHECKMULTISIG` as `Spend` does: last
/// signature against last key first, the same encoding gates on every
/// examined pair, NULLFAIL on a failing check with a non-empty signature
/// (N-259, see `verifyMultiSigReal`). The lists come from `array_literal`
/// bindings or array-of-bytes args.
///
/// `checkPreimage(preimage)` computes `hash256(preimage)`
/// (`SHA256(SHA256(preimage))`) and compares to `ctx.sighash` byte-for-byte
/// — the on-chain `OP_PUSH_TX` semantic.
///
/// F-0227: pass the BIP-143 preimage as `args["txPreimage"]`, hex in `.bytes`.
/// Every `extract*` builtin reads it, and one too short for its field returns
/// `error.ScriptNumberError`, as OP_SPLIT aborts. The state in its scriptCode
/// must be `current_state`, and the code in it must be that of `ctx.artifact`
/// with `constructor_args`, from after the OP_CODESEPARATOR the method checks
/// the preimage at. A method that creates a continuation is refused: its output scripts cannot be rebuilt here, so the preimage's
/// hashOutputs cannot be checked. Both return `error.AssertionFailure`, with
/// the cause in `AssertionFailureInfo.reason`.
pub fn executeOnChainAuthoritative(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    ctx: RealCryptoCtx,
) StrictError!NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, true, &ctx, null, null);
}

/// Like `executeOnChainAuthoritative` but additionally populates
/// `out_info.method_name` and `out_info.binding_name` with the failing
/// context when `error.AssertionFailure` is returned. Use this from
/// drivers that need the structured `{error, methodName, bindingName}`
/// envelope on the wire. Symmetrical to `executeStrictWithFailureInfo`.
pub fn executeOnChainAuthoritativeWithFailureInfo(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    ctx: RealCryptoCtx,
    out_info: *AssertionFailureInfo,
) StrictError!NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, true, &ctx, out_info, null);
}

/// Like `computeNewState` but also returns data outputs resolved from
/// `this.addDataOutput(...)` calls in declaration order. Caller owns both
/// the state map and the returned data-output slice (including each
/// entry's `script`).
pub fn computeNewStateAndDataOutputs(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
) !NewStateResult {
    return runMethod(allocator, anf, method_name, current_state, args, constructor_args, false, null, null, null) catch |err| switch (err) {
        // Lenient mode never reports AssertionFailure (asserts are skipped),
        // but the unified runMethod return type includes it, so coerce away.
        // Likewise lenient mode without a MockEnv cannot surface
        // MissingWitness — the auto-injected params either get values
        // (none/empty) or stay unbound (also fine for lenient).
        error.AssertionFailure => unreachable,
        error.MissingWitness => unreachable,
        else => |e| return e,
    };
}

/// Internal worker shared by `computeNewStateAndDataOutputs` (strict=false) and
/// `executeStrict` (strict=true). Returns the StrictError union; lenient
/// callers prove the AssertionFailure variant is unreachable.
fn runMethod(
    allocator: std.mem.Allocator,
    anf: *const ANFProgram,
    method_name: []const u8,
    current_state: std.StringHashMap(ANFValue),
    args: std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    strict: bool,
    real_crypto: ?*const RealCryptoCtx,
    out_failure_info: ?*AssertionFailureInfo,
    mock_env: ?*const MockEnv,
) StrictError!NewStateResult {
    // Use an arena for all intermediate allocations during interpretation
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const arena_alloc = arena.allocator();

    // Find the method
    var method: ?*const ANFMethod = null;
    for (anf.methods) |*m| {
        if (m.is_public and std.mem.eql(u8, m.name, method_name)) {
            method = m;
            break;
        }
    }

    if (method == null) return StrictError.MethodNotFound;
    const meth = method.?;

    // Initialize environment with property values
    var env = std.StringHashMap(ANFValue).init(arena_alloc);

    // Build constructor param index: position among non-initialized properties.
    // Properties with initialValue are excluded from the constructor, so
    // constructor_args[i] corresponds to the i-th property without initialValue.
    var ctor_idx = std.StringHashMap(usize).init(arena_alloc);
    {
        var ci: usize = 0;
        for (anf.properties) |prop| {
            if (prop.initial_value == null) {
                try ctor_idx.put(prop.name, ci);
                ci += 1;
            }
        }
    }

    for (anf.properties) |prop| {
        // A readonly property is part of the script, so on chain the state cannot
        // set it: its initial value or constructor arg wins.
        const fixed = real_crypto != null and prop.readonly and
            (prop.initial_value != null or ctor_idx.get(prop.name).? < constructor_args.len);
        if (if (fixed) null else current_state.get(prop.name)) |val| {
            try env.put(prop.name, val);
        } else if (prop.initial_value) |iv| {
            try env.put(prop.name, iv);
        } else if (ctor_idx.get(prop.name)) |ci| {
            if (ci < constructor_args.len) {
                try env.put(prop.name, constructor_args[ci]);
            }
        }
    }

    // Load method params (skip implicit ones)
    for (meth.params) |param| {
        // F-024 (R14): a caller that knows the continuation's satoshis binds
        // `_newAmount` (what `continuationAmount()` reads), and one that knows
        // the spent UTXO's satoshis passes them as an INTEGER `txPreimage` (a
        // real preimage is bytes), which `extractAmount` then returns.
        // F-0227: on-chain mode takes the real preimage, as hex.
        const caller_bound = if (args.get(param.name)) |v|
            std.mem.eql(u8, param.name, "_newAmount") or
                (std.mem.eql(u8, param.name, "txPreimage") and (v == .int or (v == .bytes and real_crypto != null)))
        else
            false;
        if (isImplicitParam(param.name) and !caller_bound) continue;
        if (args.get(param.name)) |val| {
            try env.put(try paramSlot(arena_alloc, anf, param.name), val);
        } else if (std.mem.endsWith(u8, param.name, "@local")) {
            // N-360: a property-named public param the method reassigns is
            // bound in the ANF under its `<name>@local` slot; the caller's args
            // (and the ABI) use the source name.
            if (args.get(param.name[0 .. param.name.len - "@local".len])) |val| {
                try env.put(param.name, val);
            }
        }
    }

    // Track state mutations, data outputs, and raw outputs. Both output
    // arenas hold arena-allocated scripts; we dupe them into the caller
    // allocator below so they survive the arena deinit.
    var state_delta = std.StringHashMap(ANFValue).init(arena_alloc);
    var data_outputs_arena = std.ArrayList(DataOutputEntry).empty;
    var raw_outputs_arena = std.ArrayList(DataOutputEntry).empty;
    // Source-ordered state-class outputs (state continuation + raw), finding
    // G1. Arena-backed during interpretation (raw scripts reference env-held
    // arena slices); duped into the caller allocator below so they survive the
    // arena deinit.
    var ordered_outputs_arena = std.ArrayList(OrderedOutputEntry).empty;

    // Walk bindings — strict-mode context (or null for lenient). When
    // `real_crypto` is non-null we wire it into StrictCtx so crypto
    // built-ins can verify against the supplied sighash instead of
    // mock-returning true.
    var strict_ctx_storage: StrictCtx = .{ .method_name = method_name, .real_crypto = real_crypto };
    const strict_ctx_ptr: ?*StrictCtx = if (strict) &strict_ctx_storage else null;
    // Side map for numeric byte-array-op results (see EvalCtx.script_bytes).
    // Arena-backed — freed with everything else at arena.deinit.
    var script_bytes_map = std.StringHashMap([]const u8).init(arena_alloc);
    const eval_ctx: EvalCtx = .{ .strict = strict_ctx_ptr, .mock_env = mock_env, .script_bytes = &script_bytes_map, .ordered_outputs = &ordered_outputs_arena };
    // F-0161 (N1): no stale non-numeric-read flag from an earlier call.
    non_numeric_read = false;
    (bound: {
        if (real_crypto) |rc| bindPreimage(arena_alloc, &strict_ctx_storage, rc, meth, anf, &env, constructor_args, &script_bytes_map) catch |err| break :bound err;
        break :bound evalBindings(arena_alloc, meth.body, &env, &state_delta, &data_outputs_arena, &raw_outputs_arena, anf, eval_ctx);
    }) catch |err| {
        // On strict-mode AssertionFailure, populate the caller-supplied
        // out_failure_info (if any) so the driver can emit a structured
        // {error, methodName, bindingName} envelope on the wire. Both names
        // are slices into the ANF program's own storage, not the arena, so
        // they remain valid after this function returns.
        if (err == error.AssertionFailure or err == error.MissingWitness) {
            if (out_failure_info) |info| {
                info.method_name = strict_ctx_storage.method_name;
                info.binding_name = strict_ctx_storage.last_binding_name;
                info.reason = strict_ctx_storage.refusal;
            }
        }
        return err;
    };

    // Merge with current state — use caller allocator for result
    var result = std.StringHashMap(ANFValue).init(allocator);
    var cs_it = current_state.iterator();
    while (cs_it.next()) |entry| {
        try result.put(entry.key_ptr.*, entry.value_ptr.*);
    }
    var sd_it = state_delta.iterator();
    while (sd_it.next()) |entry| {
        // For bytes values from the arena, we need to dupe them into the caller allocator
        const val = switch (entry.value_ptr.*) {
            .bytes => |b| ANFValue{ .bytes = try allocator.dupe(u8, b) },
            else => entry.value_ptr.*,
        };
        try result.put(entry.key_ptr.*, val);
    }

    // Dupe data-output and raw-output scripts into the caller allocator so
    // they survive the arena deinit.
    const do_out = try allocator.alloc(DataOutputEntry, data_outputs_arena.items.len);
    for (data_outputs_arena.items, 0..) |d, i| {
        do_out[i] = .{ .satoshis = d.satoshis, .script = try allocator.dupe(u8, d.script) };
    }
    const ro_out = try allocator.alloc(DataOutputEntry, raw_outputs_arena.items.len);
    for (raw_outputs_arena.items, 0..) |d, i| {
        ro_out[i] = .{ .satoshis = d.satoshis, .script = try allocator.dupe(u8, d.script) };
    }

    // Dupe the source-ordered outputs (finding G1). `.raw` entries carry a
    // caller-owned script dupe; `.state` entries carry an empty script.
    const oo_out = try allocator.alloc(OrderedOutputEntry, ordered_outputs_arena.items.len);
    for (ordered_outputs_arena.items, 0..) |o, i| {
        oo_out[i] = .{
            .kind = o.kind,
            .satoshis = o.satoshis,
            .script = if (o.kind == .raw) try allocator.dupe(u8, o.script) else "",
        };
    }

    return .{ .state = result, .data_outputs = do_out, .raw_outputs = ro_out, .outputs = oo_out };
}

// ---------------------------------------------------------------------------
// Implicit parameter detection
// ---------------------------------------------------------------------------

fn isImplicitParam(name: []const u8) bool {
    return std.mem.eql(u8, name, "_changePKH") or
        std.mem.eql(u8, name, "_changeAmount") or
        std.mem.eql(u8, name, "_newAmount") or
        std.mem.eql(u8, name, "txPreimage");
}

// ---------------------------------------------------------------------------
// Binding evaluation
// ---------------------------------------------------------------------------

/// F-164 (round 2): Zig port of the TS reference's
/// `detectAutoInjectedPrologueAsserts` (packages/runar-sdk/src/anf-interpreter.ts)
/// — see that function's doc comment for the full rationale. Structural
/// (shape/position-based, NOT binding-name-based) detection of the fixed
/// 8-binding sequence `compilers/zig/src/passes/anf_lower.zig`'s
/// stateful-prologue emitter injects at the START of every public
/// StatefulSmartContract method:
///
///   [0] load_param txPreimage
///   [1] check_preimage(preimage: [0])
///   [2] assert([1])                              <- mocked in strict mode
///   [3] load_param txPreimage
///   [4] call extractSigHashType([3])
///   [5] load_const <declared sighash mode>
///   [6] bin_op === ([4], [5])
///   [7] assert([6])                              <- mocked in strict mode
///
/// This sequence can only appear at index 0 of a bindings slice — the
/// compiler emits it before a single line of developer code, so a
/// user-written assert (even one that also calls `extractSigHashType`) is
/// lowered AFTER it, at a later index, and is never matched here.
///
/// We don't mark these two ANF nodes with the existing
/// `is_auto_injected_state_check` field the way the exit-time
/// continuation-hash assert is marked: that field is part of the
/// serialized ANF IR, and setting it on the prologue asserts would add a
/// key to `conformance/tests/*/expected-ir.json` for every stateful
/// fixture — a compiler-golden move this item must not cause.
fn detectAutoInjectedPrologue(bindings: []const ANFBinding) bool {
    if (bindings.len < 8) return false;
    const b0 = bindings[0];
    const b1 = bindings[1];
    const b2 = bindings[2];
    const b3 = bindings[3];
    const b4 = bindings[4];
    const b5 = bindings[5];
    const b6 = bindings[6];
    const b7 = bindings[7];
    if (b0.value != .load_param or !std.mem.eql(u8, b0.value.load_param.name, "txPreimage")) return false;
    if (b1.value != .check_preimage) return false;
    if (b2.value != .assert_node or !std.mem.eql(u8, b2.value.assert_node.value, b1.name)) return false;
    if (b3.value != .load_param or !std.mem.eql(u8, b3.value.load_param.name, "txPreimage")) return false;
    if (b4.value != .call or !std.mem.eql(u8, b4.value.call.func, "extractSigHashType")) return false;
    if (b4.value.call.args.len == 0 or !std.mem.eql(u8, b4.value.call.args[0], b3.name)) return false;
    if (b5.value != .load_const) return false;
    if (b6.value != .bin_op) return false;
    const bo = b6.value.bin_op;
    if (!std.mem.eql(u8, bo.op, "===") or !std.mem.eql(u8, bo.left, b4.name) or !std.mem.eql(u8, bo.right, b5.name)) return false;
    if (b7.value != .assert_node or !std.mem.eql(u8, b7.value.assert_node.value, b6.name)) return false;
    return true;
}

fn evalBindings(
    allocator: std.mem.Allocator,
    bindings: []const ANFBinding,
    env: *std.StringHashMap(ANFValue),
    state_delta: *std.StringHashMap(ANFValue),
    data_outputs: *std.ArrayList(DataOutputEntry),
    raw_outputs: *std.ArrayList(DataOutputEntry),
    anf: *const ANFProgram,
    eval_ctx: EvalCtx,
) error{ OutOfMemory, AssertionFailure, MissingWitness, ScriptNumberError, NotModelled }!void {
    // F-164 (round 2): computed ONCE per bindings slice (cheap — bails out
    // at the first mismatched binding for every non-prologue slice,
    // including every nested if/loop body). See detectAutoInjectedPrologue.
    const is_prologue = detectAutoInjectedPrologue(bindings);
    for (bindings, 0..) |binding, idx| {
        if (eval_ctx.strict) |ctx| {
            ctx.last_binding_name = binding.name;
            ctx.mock_this_prologue_assert = is_prologue and ctx.real_crypto == null and (idx == 2 or idx == 7);
        }
        const val = try evalNode(allocator, binding.value, binding.name, env, state_delta, data_outputs, raw_outputs, anf, eval_ctx);
        // F-0161 (N1): this binding read a non-numeric ByteString as a number.
        if (non_numeric_read) {
            non_numeric_read = false;
            return error.NotModelled;
        }
        try env.put(binding.name, val);
        // A ByteString that an operation makes is not the argument whose name it takes.
        if (val == .bytes) switch (binding.value) {
            .call, .bin_op, .unary_op => _ = eval_ctx.script_bytes.remove(binding.name),
            else => {},
        };
    }
}

/// The env / side-map key of parameter `name`. A property and a parameter of one
/// name are two values on chain, so the parameter gets a key of its own:
/// load_param and load_prop must not read each other's value.
fn paramSlot(allocator: std.mem.Allocator, anf: *const ANFProgram, name: []const u8) error{OutOfMemory}![]const u8 {
    for (anf.properties) |p| {
        if (std.mem.eql(u8, p.name, name)) return std.fmt.allocPrint(allocator, "{s}@param", .{name});
    }
    return name;
}

fn evalNode(
    allocator: std.mem.Allocator,
    node: ANFNode,
    // Name of the binding this node's result is stored under. Used as the key
    // for the byte-array-op side map (see EvalCtx.script_bytes) so a chained
    // op can look up this result's raw stack bytes by the operand ref.
    binding_name: []const u8,
    env: *std.StringHashMap(ANFValue),
    state_delta: *std.StringHashMap(ANFValue),
    data_outputs: *std.ArrayList(DataOutputEntry),
    raw_outputs: *std.ArrayList(DataOutputEntry),
    anf: *const ANFProgram,
    eval_ctx: EvalCtx,
) error{ OutOfMemory, AssertionFailure, MissingWitness, ScriptNumberError, NotModelled }!ANFValue {
    const strict_ctx = eval_ctx.strict;
    switch (node) {
        .load_param => |lp| {
            // Consult the MockEnv witness map FIRST for auto-injected intent
            // params (`_prevOutScript_<idx>`, `_serialisedOutputs`). If the
            // ANF references such a param and the caller did not bind it
            // via MockEnv.setPrevOutScript / setSerialisedOutputs, surface
            // `error.MissingWitness` so the driver can emit a clear
            // diagnostic — mirrors the TS interpreter's "requires witness
            // bytes" error.
            const is_witness_param = std.mem.startsWith(u8, lp.name, "_prevOutScript_") or
                std.mem.eql(u8, lp.name, "_serialisedOutputs");
            if (is_witness_param) {
                if (eval_ctx.mock_env) |me| {
                    if (me.witness_bytes.get(lp.name)) |bytes_hex| {
                        return .{ .bytes = bytes_hex };
                    }
                    return error.MissingWitness;
                }
                // No MockEnv supplied — fall through to env so existing
                // callers (which may still set the param via `args`) keep
                // working. If nothing is bound, return none and the
                // downstream desugar will fail its hash check, which
                // matches lenient behaviour.
            }
            // F-0202: a private helper's parameter slot holds the caller's stack
            // item, so its raw bytes (seeded under the param name by
            // evalMethodCall) follow the load. A public method's params have no
            // entry: this clears.
            const slot = try paramSlot(allocator, anf, lp.name);
            try aliasScriptBytes(eval_ctx.script_bytes, slot, binding_name);
            return env.get(slot) orelse anf_none;
        },
        .load_prop => |lp| {
            // F-0488: the property slot keeps the exact bytes update_prop left
            // there.
            try aliasScriptBytes(eval_ctx.script_bytes, lp.name, binding_name);
            return env.get(lp.name) orelse anf_none;
        },
        .load_const => |lc| {
            // Handle @ref: aliases and @this marker
            switch (lc.value) {
                .bytes => |b| {
                    if (b.len > 5 and std.mem.startsWith(u8, b, "@ref:")) {
                        // ALIAS: this binding IS the target's stack slot, so it
                        // inherits (or, when the target has none, drops) the
                        // target's raw byte-op width. See `aliasScriptBytes`.
                        const target = b[5..];
                        try aliasScriptBytes(eval_ctx.script_bytes, target, binding_name);
                        return env.get(target) orelse anf_none;
                    }
                    if (std.mem.eql(u8, b, "@this")) {
                        return anf_none;
                    }
                },
                else => {},
            }
            return lc.value;
        },
        .bin_op => |bo| {
            const left = env.get(bo.left) orelse anf_none;
            const right = env.get(bo.right) orelse anf_none;
            if (isWide(left) or isWide(right)) return error.ScriptNumberError;
            // Numeric byte-array ops (& | ^ << >>) thread the operands' real
            // stack bytes so CHAINED expressions match the deployed script (a
            // shift/bitwise result can be non-minimal; the next length-sensitive
            // op must see that). ByteString ops (result_type 'bytes' / bytes
            // operands) fall through to evalBinOp's minimal-operand path, which
            // stays byte-identical for a SINGLE op on minimal operands.
            if (isNumericByteOp(bo.op, bo.result_type, left, right)) {
                const op_byte = bo.op[0]; // '&' '|' '^' '<' (<<) '>' (>>)
                // Left raw bytes: prior byte-op result from the side map, else
                // this value's minimal script-number encoding.
                const ab: []const u8 = eval_ctx.script_bytes.get(bo.left) orelse
                    try minimalBytesArena(allocator, toInt(left));
                const rb: []const u8 = blk: {
                    if (op_byte == '<' or op_byte == '>') {
                        // Shift count is read as a number on-chain — only `ab`'s
                        // length matters, so the count never enters the side map.
                        // But being read AS A NUMBER means the count itself must
                        // be minimally encoded, or the shift aborts.
                        try assertMinimalNumericOperand(eval_ctx, bo.right, right);
                        break :blk try shiftBytes(allocator, op_byte, ab, toInt(right));
                    }
                    const bb: []const u8 = eval_ctx.script_bytes.get(bo.right) orelse
                        try minimalBytesArena(allocator, toInt(right));
                    break :blk try bitwiseBytes(allocator, op_byte, ab, bb);
                };
                try eval_ctx.script_bytes.put(binding_name, rb);
                return .{ .int = scriptNumDecode(rb) };
            }
            // Numeric consumers decode BOTH operands with fRequireMinimal, so a
            // threaded non-minimal intermediate (e.g. the 1-byte [0x00] that
            // `1 >> 1` leaves) aborts the script rather than silently
            // re-minimising to 0. Byte-typed ops are exempt: they never carry
            // threaded bytes and OP_CAT/OP_EQUAL impose no numeric decode.
            const is_bytes_path = std.mem.eql(u8, bo.result_type, "bytes") or
                (left == .bytes and right == .bytes);
            if (isNumericConsumerOp(bo.op) and !is_bytes_path) {
                try assertMinimalNumericOperand(eval_ctx, bo.left, left);
                try assertMinimalNumericOperand(eval_ctx, bo.right, right);
            }
            return try evalBinOp(allocator, bo.op, left, right, bo.result_type);
        },
        .unary_op => |uo| {
            const operand = env.get(uo.operand) orelse anf_none;
            if (isWide(operand)) return error.ScriptNumberError;
            // Numeric OP_INVERT threads raw stack bytes for chained expressions,
            // same as the bitwise/shift ops above. Bytes-typed `~` and other
            // unary ops use evalUnaryOp's minimal/native path (unchanged).
            if (std.mem.eql(u8, uo.op, "~") and !std.mem.eql(u8, uo.result_type, "bytes") and operand != .bytes) {
                const ab: []const u8 = eval_ctx.script_bytes.get(uo.operand) orelse
                    try minimalBytesArena(allocator, toInt(operand));
                const rb = try invertBytes(allocator, ab);
                try eval_ctx.script_bytes.put(binding_name, rb);
                return .{ .int = scriptNumDecode(rb) };
            }
            // Every other unary op reads its operand as a script NUMBER
            // (`-` -> OP_NEGATE) or coerces it to a boolean (`!` -> OP_NOT),
            // both fRequireMinimal decodes. `~` never reaches here on the
            // numeric path — it is a byte op and must keep accepting
            // non-minimal bytes.
            try assertMinimalNumericOperand(eval_ctx, uo.operand, operand);
            // N-281: `-minInt(i64)` has no i64 representation; `evalUnaryOp`'s
            // `-%val` would wrap instead of returning the on-chain value. Same
            // rejection channel as the N-163 `*` / math-builtin overflow
            // refusals above.
            if (std.mem.eql(u8, uo.op, "-") and toInt(operand) == std.math.minInt(i64)) {
                return error.ScriptNumberError;
            }
            // F-0161 (TS F-145): an operator `evalUnaryOp` does not model is
            // refused instead of passing the operand through.
            if (!unaryOpModelled(uo.op, uo.result_type)) return error.NotModelled;
            return evalUnaryOp(allocator, uo.op, operand, uo.result_type);
        },
        .call => |c| {
            // N-163: `verifyRabinSig` is the one builtin that legitimately takes
            // values outside i64 (Rabin keys / signatures), and it does no
            // integer math here. Every other builtin would compute with a
            // `.wide` argument as 0.
            // D11: `sha256Finalize` takes its msgBitLen as an integer in
            // [0, 2^64), so a value in [2^63, 2^64) arrives `.wide`; it does
            // its own range check below instead of the blanket refusal.
            if (!std.mem.eql(u8, c.func, "verifyRabinSig") and !std.mem.eql(u8, c.func, "sha256Finalize")) {
                for (c.args) |arg_ref| {
                    if (isWide(env.get(arg_ref) orelse anf_none)) return error.ScriptNumberError;
                }
            }
            // X-0044: `verifyRabinSig` reads each operand's STACK BYTES (the
            // script appends 0x00 and applies OP_BIN2NUM, F-144), so it takes
            // the threaded bytes and skips the minimal-operand gate below:
            // OP_CAT does not require a minimal encoding.
            if (std.mem.eql(u8, c.func, "verifyRabinSig")) {
                if (c.args.len != 4) return error.NotModelled;
                var ops: [4][]const u8 = undefined;
                for (c.args, 0..) |arg_ref, i| {
                    ops[i] = try rabinOperandBytes(allocator, eval_ctx, arg_ref, env.get(arg_ref) orelse anf_none);
                }
                // Round 2 (review B1): where the compiled script ABORTS this
                // aborts too (error.ScriptNumberError, the abort channel), in
                // every mode, instead of answering false. The script aborts
                // at exactly two OP_VERIFY gates, in this order (measured on
                // the real Spend engine): padding >= 65536 (BUG-010) and
                // sig >= n (F-368; n = 0 always trips it).
                if (leTrimmed(ops[2]).len > 2) return error.ScriptNumberError;
                if (leUnsignedOrder(ops[1], ops[3]) != .lt) return error.ScriptNumberError;
                return .{ .boolean = runar_builtins.verifyRabinSig(ops[0], ops[1], ops[2], ops[3]) };
            }
            // The single funnel every numeric builtin (`abs`, `min`, `max`,
            // `within`, `safediv`, `clamp`, `sign`, `bool`, ...) reads its
            // operands through. A bigint argument is exactly what those builtins
            // decode with fRequireMinimal on chain. The only ByteString with an
            // entry here is the bound preimage, which the gate skips, so gating
            // every argument costs nothing and cannot miss a builtin.
            // `pack` is exempt (#320): it opens with OP_BIN2NUM, which normalises.
            if (!std.mem.eql(u8, c.func, "pack")) for (c.args) |arg_ref| {
                try assertMinimalNumericOperand(eval_ctx, arg_ref, env.get(arg_ref) orelse anf_none);
            };
            // D11: the compiled script's partial-SHA-256 finalize. It used to
            // fall through to the `none` default, so a state field derived
            // from it was silently wrong. What the script refuses (F-114 state
            // size, F-142 remaining length, GK-BUG-013 msgBitLen domain) takes
            // the on-chain-abort channel; Zig has no message channel.
            if (std.mem.eql(u8, c.func, "sha256Finalize")) {
                return sha256FinalizeVal(allocator, getArg(c.args, 0, env), getArg(c.args, 1, env), getArg(c.args, 2, env));
            }
            // D16: one SHA-256 block compression. It used to fall through to
            // the `none` default. What the script refuses (F-114: a state that
            // is not 32 bytes or a block that is not 64) takes the same
            // on-chain-abort channel as sha256Finalize.
            if (std.mem.eql(u8, c.func, "sha256Compress")) {
                return sha256CompressVal(allocator, getArg(c.args, 0, env), getArg(c.args, 1, env));
            }
            // F-0712: verifyWOTS as the compiled script computes it. It used
            // to fall through to the NotModelled refusal, so every stateful
            // method that calls it was refused. A script abort takes the same
            // on-chain-abort channel as sha256Compress.
            if (std.mem.eql(u8, c.func, "verifyWOTS")) {
                if (c.args.len != 3) return error.NotModelled;
                return verifyWotsVal(allocator, getArg(c.args, 0, env), getArg(c.args, 1, env), getArg(c.args, 2, env));
            }
            // Strict mode: a `call(assert, x)` lowering path must enforce the
            // predicate the same way the dedicated `assert` ANF node does.
            // Crypto built-ins (`checkSig`, `checkMultiSig`, `checkPreimage`)
            // still mock-return `true` even in strict mode; only explicit
            // `assert(...)` predicates are enforced.
            if (strict_ctx != null and std.mem.eql(u8, c.func, "assert")) {
                const arg = if (c.args.len > 0) (env.get(c.args[0]) orelse anf_none) else anf_none;
                if (!isTruthy(arg)) return error.AssertionFailure;
                return anf_none;
            }
            // A math builtin whose compiled script ABORTS on these operands
            // (zero divisor, the pow exponent guard, sqrt of a negative) fails
            // the spend, like a byte-op abort; `evalCall` would otherwise
            // invent a value (F-134).
            if (mathBuiltinAborts(c.func, c.args, env)) return error.ScriptNumberError;
            if (splitBuiltinAborts(c.func, c.args, env)) return error.ScriptNumberError;
            // D12: byte builtins whose script aborts (num2bin / int2str too
            // narrow or negative, reverseBytes past its 520-byte bound) or
            // whose value lies outside i64 (bin2num).
            if (bytesBuiltinAborts(c.func, c.args, env)) return error.ScriptNumberError;
            // N-163: not an on-chain abort — the script computes the value,
            // but it lies outside the i64 this interpreter represents. Refuse
            // through the same channel rather than return a wrapped value.
            if (mathBuiltinOverflowsI64(c.func, c.args, env)) return error.ScriptNumberError;
            const real_crypto = if (strict_ctx) |sc| sc.real_crypto else null;
            // F-0227: on-chain mode reads every field from the preimage, never
            // a mock.
            if (real_crypto != null) {
                if (preimageField(c.func)) |field| {
                    const hex = (try splitPreimage(allocator, field, getArg(c.args, 0, env))) orelse return error.ScriptNumberError;
                    if (field.kind == .bytes) return .{ .bytes = hex };
                    const number = if (field.kind == .unsigned) try std.mem.concat(allocator, u8, &.{ hex, "00" }) else hex;
                    return .{ .int = bin2numInt(number) orelse return error.ScriptNumberError };
                }
            }
            if (real_crypto != null and std.mem.eql(u8, c.func, "checkPreimage")) {
                const bound = c.args.len > 0 and eval_ctx.script_bytes.contains(c.args[0]);
                return checkBoundPreimage(allocator, strict_ctx.?, getArg(c.args, 0, env), bound, .{});
            }
            if (real_crypto != null and (std.mem.eql(u8, c.func, "checkSig") or std.mem.eql(u8, c.func, "checkMultiSig"))) {
                try checkSignatureDigest(getArg(c.args, 0, env), strict_ctx.?);
            }
            // N-197: OP_CHECKSIG ABORTS on a malformed signature or public-key
            // encoding; it does not push false. Answering false let
            // `checkSig(a, A) || checkSig(b, B)` take the other arm and accept a
            // spend the chain aborts on. Same rejection channel as the
            // OP_SPLIT / math aborts above.
            if (real_crypto != null and std.mem.eql(u8, c.func, "checkSig")) {
                if (checkSigEncodingError(allocator, getArg(c.args, 0, env), getArg(c.args, 1, env)) != null) {
                    return error.ScriptNumberError;
                }
            }
            // N-259: on-chain checkMultiSig runs OP_CHECKMULTISIG as Spend does
            // (`verifyMultiSigReal`); an abort (malformed encoding of an
            // examined pair, NULLFAIL, N > M) takes the same rejection channel.
            if (real_crypto) |rc| {
                if (std.mem.eql(u8, c.func, "checkMultiSig")) {
                    const ok = verifyMultiSigReal(allocator, getArg(c.args, 0, env), getArg(c.args, 1, env), rc.sighash) orelse
                        return error.ScriptNumberError;
                    return .{ .boolean = ok };
                }
            }
            const result = try evalCall(allocator, c.func, c.args, env, real_crypto, eval_ctx.mock_env);
            // N-198: NULLFAIL (BIP146). On a node, a NON-EMPTY signature that
            // does not verify aborts the script; only an empty one pushes
            // false. So the arm of `checkSig(a, A) || checkSig(b, B)` that must
            // fail takes an empty signature (EMPTY_SIG, issue #106). `Spend`
            // has no NULLFAIL. Same rejection channel as the N-197 gate above.
            if (real_crypto != null and std.mem.eql(u8, c.func, "checkSig")) {
                const failed = switch (result) {
                    .boolean => |b| !b,
                    else => false,
                };
                const sig_nonempty = switch (getArg(c.args, 0, env)) {
                    .bytes => |b| b.len > 0,
                    else => false,
                };
                if (failed and sig_nonempty) return error.ScriptNumberError;
            }
            return result;
        },
        .method_call => |mc| {
            return evalMethodCall(allocator, mc.method, mc.args, env, state_delta, data_outputs, raw_outputs, anf, eval_ctx, binding_name);
        },
        .if_node => |ifn| {
            const cond = env.get(ifn.cond) orelse anf_none;
            const branch = if (isTruthy(cond)) ifn.then_branch else ifn.else_branch;
            try evalBindings(allocator, branch, env, state_delta, data_outputs, raw_outputs, anf, eval_ctx);
            if (branch.len > 0) {
                // ALIAS: the `if` binding adopts the taken arm's last slot.
                const last_name = branch[branch.len - 1].name;
                try aliasScriptBytes(eval_ctx.script_bytes, last_name, binding_name);
                return env.get(last_name) orelse anf_none;
            }
            return anf_none;
        },
        .loop_node => |ln| {
            var last_val: ANFValue = anf_none;
            for (0..ln.count) |i| {
                // Iteration `i` binds `start + i*step` (issue #121).
                try env.put(ln.iter_var, .{ .int = ln.start + @as(i64, @intCast(i)) * ln.step });
                try evalBindings(allocator, ln.body, env, state_delta, data_outputs, raw_outputs, anf, eval_ctx);
                if (ln.body.len > 0) {
                    // ALIAS: the `loop` binding adopts the body's last slot.
                    const last_name = ln.body[ln.body.len - 1].name;
                    try aliasScriptBytes(eval_ctx.script_bytes, last_name, binding_name);
                    last_val = env.get(last_name) orelse anf_none;
                }
            }
            return last_val;
        },
        .assert_node => |an| {
            // Strict mode: evaluate the referenced predicate and abort with
            // `error.AssertionFailure` if it is falsy. Lenient mode skips
            // (the on-chain script handles enforcement). Crypto built-ins
            // remain mocked even in strict mode — see `executeStrict` doc.
            //
            // Marker-based skip: the auto-injected stateful-continuation
            // assert (`hash256(continuationOutputs) === extractOutputHash(
            // preimage)`) carries `is_auto_injected_state_check = true`
            // (set in `compilers/zig/src/passes/anf_lower.zig`). The
            // on-chain VM is authoritative for that check; off-chain we
            // have no realistic continuation hash. Developer-written
            // covenant asserts with the identical IR shape carry no
            // marker and ARE enforced (see BUG-002).
            if (strict_ctx) |ctx| {
                if (an.is_auto_injected_state_check) {
                    // F-0227: on-chain mode must not skip a check it cannot make.
                    if (ctx.real_crypto == null) return anf_none;
                    ctx.refusal = "the continuation outputs cannot be rebuilt off-chain, so their hash cannot be checked against the preimage hashOutputs";
                    return error.AssertionFailure;
                }
                // F-164 (round 2): the auto-injected prologue's
                // checkPreimage assert and sighash-type assert (detected
                // structurally — see detectAutoInjectedPrologue, set per
                // binding by evalBindings) are mocked in plain strict
                // mode, matching PROTOCOL.md's documented "crypto
                // built-ins still mock-return true" contract. Always
                // false when real_crypto is set, so
                // executeOnChainAuthoritative keeps enforcing both for
                // real.
                if (ctx.mock_this_prologue_assert) return anf_none;
                if (an.value.len > 0) {
                    const predicate = env.get(an.value) orelse anf_none;
                    if (!isTruthy(predicate)) return error.AssertionFailure;
                }
            }
            return anf_none;
        },
        .update_prop => |up| {
            const new_val = env.get(up.value) orelse anf_none;
            try env.put(up.name, new_val);
            try state_delta.put(up.name, new_val);
            // F-0488: the script renames the value's slot to the property; no
            // re-encoding happens until the state is serialized at the end.
            try aliasScriptBytes(eval_ctx.script_bytes, up.value, up.name);
            return anf_none;
        },
        .add_output => |ao| {
            // Extract implicit state changes from stateValues array.
            if (ao.state_values.len > 0) {
                // Collect mutable properties
                var mut_idx: usize = 0;
                for (anf.properties) |prop| {
                    if (!prop.readonly and mut_idx < ao.state_values.len) {
                        const ref = ao.state_values[mut_idx];
                        const new_val = env.get(ref) orelse anf_none;
                        // env is NOT written: only update_prop changes a property
                        // (#197); a later load_prop must not see this output's value.
                        try state_delta.put(prop.name, new_val);
                        mut_idx += 1;
                    }
                }
            }
            // Record the state continuation in SOURCE order (finding G1): a
            // method may interleave raw outputs around it, and the on-chain
            // covenant folds them into hashOutputs in exactly this order.
            const sat_val = env.get(ao.satoshis) orelse anf_none;
            if (isWide(sat_val)) return error.ScriptNumberError;
            try eval_ctx.ordered_outputs.append(allocator, .{ .kind = .state, .satoshis = toInt(sat_val) });
            return anf_none;
        },
        .add_data_output => |ado| {
            // Resolve the two arg refs from env and record the data output.
            const sat_val = env.get(ado.satoshis) orelse anf_none;
            if (isWide(sat_val)) return error.ScriptNumberError;
            const script_val = env.get(ado.script_bytes) orelse anf_none;
            const sats: i64 = toInt(sat_val);
            const script_bytes: []const u8 = switch (script_val) {
                .bytes => |b| b,
                else => "",
            };
            try data_outputs.append(allocator, .{
                .satoshis = sats,
                .script = try allocator.dupe(u8, script_bytes),
            });
            return anf_none;
        },
        .add_raw_output => |aro| {
            // `addRawOutput(satoshis, scriptBytes)`. The simulator does not
            // introspect the script bytes (they're caller-supplied raw
            // locking script); it simply forwards them in the result envelope
            // so an off-chain transaction builder can emit the output at the
            // correct index. Crypto built-ins remain mocked even in strict
            // mode (matches TS reference at
            // packages/runar-sdk/src/anf-interpreter.ts).
            const sat_val = env.get(aro.satoshis) orelse anf_none;
            if (isWide(sat_val)) return error.ScriptNumberError;
            const script_val = env.get(aro.script_bytes) orelse anf_none;
            const sats: i64 = toInt(sat_val);
            const script_bytes: []const u8 = switch (script_val) {
                .bytes => |b| b,
                else => "",
            };
            try raw_outputs.append(allocator, .{
                .satoshis = sats,
                .script = try allocator.dupe(u8, script_bytes),
            });
            // Also record in the SOURCE-ordered state-class output list so a
            // transaction builder can emit it at the correct source-order index
            // (finding G1). The script slice references env-held arena storage;
            // runMethod dupes it into the caller allocator before returning.
            try eval_ctx.ordered_outputs.append(allocator, .{ .kind = .raw, .satoshis = sats, .script = script_bytes });
            return anf_none;
        },
        // F-164: mirrors evalCall's "checkPreimage" case (mock true unless
        // a real-crypto context is active).
        .check_preimage => |cp| {
            const ctx = strict_ctx orelse return .{ .boolean = true };
            if (ctx.real_crypto == null) return .{ .boolean = true };
            return checkBoundPreimage(allocator, ctx, env.get(cp.preimage) orelse anf_none, eval_ctx.script_bytes.contains(cp.preimage), cp);
        },
        // `bindPreimage` has compared the state in the preimage with
        // `current_state`.
        .deserialize_state, .get_state_script => {
            return anf_none;
        },
        .array_literal => |al| {
            // Resolve each element ref from env into an ANFValue, then own
            // the slice on the caller's allocator. Element values are NOT
            // deep-copied: their `bytes`/inner-array storage is whatever the
            // referenced binding allocated, which already lives at least as
            // long as this evaluation.
            const elems = allocator.alloc(ANFValue, al.elements.len) catch return anf_none;
            for (al.elements, 0..) |ref, i| {
                elems[i] = env.get(ref) orelse anf_none;
            }
            return .{ .array = elems };
        },
        // F-0161 (TS F-145): with out_arity 0 an asm span is a check and
        // produces no value; otherwise its result cannot be computed off-chain.
        .raw_script => |rs| {
            if (strict_ctx) |ctx| if (ctx.real_crypto != null) {
                ctx.refusal = "an asm() span of the method cannot be checked off-chain";
                return error.AssertionFailure;
            };
            if (rs.out_arity) |n| if (n == 0) return anf_none;
            return error.NotModelled;
        },
        // F-0161 (TS F-145): FAIL CLOSED on an ANF kind this interpreter does
        // not model (it used to evaluate to none).
        .unknown => return error.NotModelled,
    }
}

// ---------------------------------------------------------------------------
// Script-number bitwise / shift semantics (byte-array ops, NOT numeric)
// ---------------------------------------------------------------------------
//
// `& | ^ ~ << >>` on bigint compile to OP_AND/OP_OR/OP_XOR/OP_INVERT/
// OP_LSHIFT/OP_RSHIFT, which operate on the RAW BYTES of each operand's
// minimal script-number encoding, not on its numeric value. AND/OR/XOR require
// equal-length operands (abort otherwise); shifts treat the bytes as a
// big-endian bit string and preserve length (LSHIFT masks off overflow MSBs).
// These helpers reproduce what the deployed script does, so the i64-valued
// interpreter agrees with it byte-for-byte. Mirrors
// packages/runar-testing/src/vm/utils.ts scriptNumber*.

/// Encode an i64 as minimal little-endian sign-magnitude bytes; 0 -> empty.
/// Writes into `buf` (needs 9 bytes for the full i64 range) and returns the
/// used sub-slice.
fn scriptNumEncode(n: i64, buf: *[9]u8) []u8 {
    if (n == 0) return buf[0..0];
    const negative = n < 0;
    // Magnitude via i128 so i64's most-negative value doesn't overflow.
    var abs: u64 = if (negative) @intCast(-@as(i128, n)) else @intCast(n);
    var len: usize = 0;
    while (abs > 0) : (len += 1) {
        buf[len] = @intCast(abs & 0xff);
        abs >>= 8;
    }
    const last = buf[len - 1];
    if (last & 0x80 != 0) {
        buf[len] = if (negative) 0x80 else 0x00;
        len += 1;
    } else if (negative) {
        buf[len - 1] = last | 0x80;
    }
    return buf[0..len];
}

/// Decode minimal little-endian sign-magnitude bytes to i64; empty -> 0.
/// Accumulates in u128 so a 9-byte encoding (e.g. i64's most-negative value)
/// never overflows a u64 shift.
fn scriptNumDecode(bytes: []const u8) i64 {
    if (bytes.len == 0) return 0;
    var result: u128 = 0;
    for (bytes, 0..) |b, i| {
        result |= @as(u128, b) << @intCast(8 * i);
    }
    const last = bytes[bytes.len - 1];
    if (last & 0x80 != 0) {
        // Clear the sign bit (MSB of the last byte) and negate.
        result &= ~(@as(u128, 0x80) << @intCast(8 * (bytes.len - 1)));
        return @intCast(-@as(i128, @intCast(result)));
    }
    return @intCast(result);
}

/// OP_AND/OP_OR/OP_XOR. `op` is '&' | '|' | '^'. Aborts on length mismatch,
/// exactly like the on-chain opcodes.
fn scriptNumBitwise(op: u8, a: i64, b: i64) error{ScriptNumberError}!i64 {
    var abuf: [9]u8 = undefined;
    var bbuf: [9]u8 = undefined;
    const av = scriptNumEncode(a, &abuf);
    const bv = scriptNumEncode(b, &bbuf);
    if (av.len != bv.len) return error.ScriptNumberError;
    var rbuf: [9]u8 = undefined;
    for (av, 0..) |x, i| {
        const y = bv[i];
        rbuf[i] = switch (op) {
            '&' => x & y,
            '|' => x | y,
            else => x ^ y,
        };
    }
    return scriptNumDecode(rbuf[0..av.len]);
}

/// OP_INVERT: flip every bit of the operand's minimal script-number bytes.
fn scriptNumInvert(a: i64) i64 {
    var abuf: [9]u8 = undefined;
    const av = scriptNumEncode(a, &abuf);
    var rbuf: [9]u8 = undefined;
    for (av, 0..) |x, i| rbuf[i] = ~x;
    return scriptNumDecode(rbuf[0..av.len]);
}

/// OP_LSHIFT/OP_RSHIFT. `op` is '<' (<<) | '>' (>>). Shifts the operand's bytes
/// as a big-endian bit string, preserving byte length (LSHIFT masks off the
/// overflow MSBs). A negative shift count aborts, like the opcodes.
fn scriptNumShift(op: u8, a: i64, shift: i64) error{ScriptNumberError}!i64 {
    if (shift < 0) return error.ScriptNumberError;
    var abuf: [9]u8 = undefined;
    const val = scriptNumEncode(a, &abuf);
    const n: usize = @intCast(shift);
    if (val.len == 0 or n == 0) return scriptNumDecode(val);
    var num: u128 = 0;
    for (val) |byte| num = (num << 8) | @as(u128, byte);
    if (op == '<') {
        num = std.math.shl(u128, num, n);
        const bit_len: usize = val.len * 8;
        const mask: u128 = std.math.shl(u128, @as(u128, 1), bit_len) -% 1;
        num &= mask;
    } else {
        num = std.math.shr(u128, num, n);
    }
    var rbuf: [9]u8 = undefined;
    var idx: usize = val.len;
    while (idx > 0) {
        idx -= 1;
        rbuf[idx] = @intCast(num & 0xff);
        num = std.math.shr(u128, num, 8);
    }
    return scriptNumDecode(rbuf[0..val.len]);
}

// ---------------------------------------------------------------------------
// Raw-byte script-number ops (chained byte-array-op threading)
// ---------------------------------------------------------------------------
//
// The scriptNum* helpers above take an i64 and re-derive its MINIMAL bytes per
// op — correct for a SINGLE op on freshly-minimal operands (what evalBinOp /
// evalUnaryOp and the truth-table test pin). The helpers below instead operate
// on RAW stack bytes supplied by the caller, so a CHAINED expression can thread
// a prior op's actual (possibly non-minimal) result bytes via the side map (see
// EvalCtx.script_bytes / the .bin_op + .unary_op arms of evalNode). All three
// allocate their result on the caller's (arena) allocator. Mirrors the
// scriptNumber*Bytes helpers in packages/runar-sdk/src/anf-interpreter.ts.

/// Whether a bin_op should thread raw stack bytes: a numeric (non-bytes)
/// `& | ^ << >>`. ByteString operands / result fall through to evalBinOp,
/// matching the TS SDK's `typeof !== 'string'` guard on both operands.
fn isNumericByteOp(op: []const u8, result_type: []const u8, left: ANFValue, right: ANFValue) bool {
    if (std.mem.eql(u8, result_type, "bytes")) return false;
    if (left == .bytes or right == .bytes) return false;
    return std.mem.eql(u8, op, "&") or std.mem.eql(u8, op, "|") or
        std.mem.eql(u8, op, "^") or std.mem.eql(u8, op, "<<") or
        std.mem.eql(u8, op, ">>");
}

/// Carry a binding's raw stack bytes across an ALIAS — a binding whose value IS
/// another binding's slot: the `load_const "@ref:<name>"` every local rebind
/// lowers to, an `if` adopting its taken arm's last value, a `loop` adopting its
/// body's. Without this, a chained length-sensitive op re-minimises the aliased
/// value and disagrees with the deployed script (NEW-006: `2 << 8` is a 1-byte
/// `0x00` on the stack but `[]` when re-minimised from `0`).
///
/// The same holds for `update_prop` and `load_prop` (F-0488): `05-stack-lower.ts`
/// renames or copies the stack slot in every one of these cases and never emits
/// an `OP_BIN2NUM`. Mirrors `aliasScriptBytes` in
/// packages/runar-sdk/src/anf-interpreter.ts.
///
/// CLEARS when `from` has no entry: the alias target is a freshly pushed,
/// minimal value, so a stale entry left by an earlier binding of the SAME name
/// (`let m0 = 2n << 8n; m0 = 300n;`) would otherwise be read as this slot's
/// width. `to` is the binding name, a slice into the ANF program's own storage,
/// so the key outlives the arena exactly like the `put` sites in `.bin_op` /
/// `.unary_op`; the value is the arena slice already held by `from`.
fn aliasScriptBytes(
    script_bytes: *std.StringHashMap([]const u8),
    from: []const u8,
    to: []const u8,
) error{OutOfMemory}!void {
    if (script_bytes.get(from)) |bytes| {
        try script_bytes.put(to, bytes);
    } else {
        _ = script_bytes.remove(to);
    }
}

/// Copy (or clear) the raw stack bytes of every property across a helper-call
/// boundary. The keys are slices into the ANF program, as in `aliasScriptBytes`.
fn copyPropertyScriptBytes(
    anf: *const ANFProgram,
    from: *const std.StringHashMap([]const u8),
    to: *std.StringHashMap([]const u8),
) error{OutOfMemory}!void {
    for (anf.properties) |prop| {
        if (from.get(prop.name)) |bytes| {
            try to.put(prop.name, bytes);
        } else {
            _ = to.remove(prop.name);
        }
    }
}

/// X-0044: the exact stack bytes of a `verifyRabinSig` operand. A numeric
/// value is its threaded byte-op bytes when it has them, else its minimal
/// Script-number encoding (a `.wide` value included); a ByteString is its raw
/// bytes (a digit-only hex padding such as "10" is bytes, never decimal).
fn rabinOperandBytes(allocator: std.mem.Allocator, eval_ctx: EvalCtx, ref: []const u8, v: ANFValue) error{ OutOfMemory, NotModelled }![]const u8 {
    if (eval_ctx.script_bytes.get(ref)) |raw| return raw;
    switch (v) {
        .int => |n| return try minimalBytesArena(allocator, n),
        .boolean => |b| return try minimalBytesArena(allocator, @intFromBool(b)),
        .wide => |text| return try decimalToScriptNum(allocator, text),
        .bytes => |hex| {
            if (hex.len >= 2 and hex[hex.len - 1] == 'n') return try decimalToScriptNum(allocator, hex[0 .. hex.len - 1]);
            if (hex.len % 2 != 0) return error.NotModelled;
            for (hex) |ch| {
                if (!std.ascii.isHex(ch)) return error.NotModelled;
            }
            const out = try allocator.alloc(u8, hex.len / 2);
            for (out, 0..) |*o, i| o.* = hexByteDecode(hex[2 * i], hex[2 * i + 1]);
            return out;
        },
        .array, .none => return error.NotModelled,
    }
}

/// `b` without its most-significant zero bytes: the same unsigned
/// little-endian value (X-0044).
fn leTrimmed(b: []const u8) []const u8 {
    var len = b.len;
    while (len > 0 and b[len - 1] == 0) len -= 1;
    return b[0..len];
}

/// Unsigned little-endian order of two stack-byte operands (X-0044).
fn leUnsignedOrder(a: []const u8, b: []const u8) std.math.Order {
    const at = leTrimmed(a);
    const bt = leTrimmed(b);
    if (at.len != bt.len) return std.math.order(at.len, bt.len);
    var i = at.len;
    while (i > 0) {
        i -= 1;
        if (at[i] != bt[i]) return std.math.order(at[i], bt[i]);
    }
    return .eq;
}

/// Minimal Script-number bytes of a decimal integer of any width (X-0044:
/// a `.wide` Rabin modulus or signature).
fn decimalToScriptNum(allocator: std.mem.Allocator, text: []const u8) error{ OutOfMemory, NotModelled }![]u8 {
    const negative = text.len > 0 and text[0] == '-';
    const digits = if (negative) text[1..] else text;
    if (digits.len == 0) return error.NotModelled;
    // 10^d < 256^(d/2 + 1); one more byte for the sign.
    const mag = try allocator.alloc(u8, digits.len / 2 + 2);
    @memset(mag, 0);
    var used: usize = 0;
    for (digits) |ch| {
        if (ch < '0' or ch > '9') return error.NotModelled;
        var carry: u16 = ch - '0';
        for (mag[0..used]) |*byte| {
            const acc: u16 = @as(u16, byte.*) * 10 + carry;
            byte.* = @truncate(acc);
            carry = acc >> 8;
        }
        while (carry > 0) : (used += 1) {
            mag[used] = @truncate(carry);
            carry >>= 8;
        }
    }
    if (used == 0) return mag[0..0];
    if (mag[used - 1] & 0x80 != 0) {
        mag[used] = if (negative) 0x80 else 0x00;
        used += 1;
    } else if (negative) {
        mag[used - 1] |= 0x80;
    }
    return mag[0..used];
}

/// Minimal little-endian sign-magnitude bytes of an i64, duped onto `allocator`.
fn minimalBytesArena(allocator: std.mem.Allocator, n: i64) error{OutOfMemory}![]u8 {
    var buf: [9]u8 = undefined;
    return allocator.dupe(u8, scriptNumEncode(n, &buf));
}

/// Whether a bin_op consumes its operands NUMERICALLY, i.e. lowers to an opcode
/// that decodes them with `fRequireMinimal = true`: OP_ADD/OP_SUB/OP_MUL/OP_DIV/
/// OP_MOD, OP_NUMEQUAL(VERIFY)/OP_NUMNOTEQUAL and the relational ops. The
/// byte-array ops `& | ^` and a shift's VALUE operand are deliberately NOT here
/// — they take raw bytes and only require equal length. `&&`/`||` cast to bool,
/// which has no minimal-encoding requirement either.
fn isNumericConsumerOp(op: []const u8) bool {
    return std.mem.eql(u8, op, "+") or std.mem.eql(u8, op, "-") or
        std.mem.eql(u8, op, "*") or std.mem.eql(u8, op, "/") or
        std.mem.eql(u8, op, "%") or std.mem.eql(u8, op, "==") or
        std.mem.eql(u8, op, "===") or std.mem.eql(u8, op, "!=") or
        std.mem.eql(u8, op, "!==") or std.mem.eql(u8, op, "<") or
        std.mem.eql(u8, op, "<=") or std.mem.eql(u8, op, ">") or
        std.mem.eql(u8, op, ">=");
}

/// Abort if `ref`'s threaded stack bytes are a NON-minimal encoding of its
/// decoded value — the exact case a numeric consumer rejects on chain
/// ("non-minimally encoded script number"). Only byte-array ops thread bytes, so
/// a ref absent from the side map is minimal by construction and always passes.
///
/// Without this, `1 >> 1` (which leaves the 1-byte `[0x00]`, NOT the empty
/// minimal zero) would be re-minimised to `0` by the numeric path: the
/// interpreter reports a VALID spend for a script that aborts on chain, leaving
/// the UTXO permanently unspendable.
fn assertMinimalNumericOperand(eval_ctx: EvalCtx, ref: []const u8, val: ANFValue) error{ScriptNumberError}!void {
    const raw = eval_ctx.script_bytes.get(ref) orelse return;
    // The bound preimage: a ByteString, not a script number.
    if (val == .bytes) return;
    var buf: [9]u8 = undefined;
    const minimal = scriptNumEncode(toInt(val), &buf);
    if (!std.mem.eql(u8, raw, minimal)) return error.ScriptNumberError;
}

/// Raw-byte OP_AND/OP_OR/OP_XOR. `op` is '&' | '|' | '^'. Aborts on length
/// mismatch (exactly like the on-chain opcodes). Result allocated on `allocator`.
fn bitwiseBytes(allocator: std.mem.Allocator, op: u8, av: []const u8, bv: []const u8) error{ ScriptNumberError, OutOfMemory }![]u8 {
    if (av.len != bv.len) return error.ScriptNumberError;
    const result = try allocator.alloc(u8, av.len);
    for (av, 0..) |x, i| {
        result[i] = switch (op) {
            '&' => x & bv[i],
            '|' => x | bv[i],
            else => x ^ bv[i],
        };
    }
    return result;
}

/// Raw-byte OP_INVERT: flip every bit, length-preserving. Result allocated.
fn invertBytes(allocator: std.mem.Allocator, av: []const u8) error{OutOfMemory}![]u8 {
    const result = try allocator.alloc(u8, av.len);
    for (av, 0..) |x, i| result[i] = ~x;
    return result;
}

/// Raw-byte OP_LSHIFT/OP_RSHIFT. `op` is '<' (<<) | '>' (>>). Treats `val` as a
/// big-endian bit string, preserving byte length (LSHIFT masks off overflow
/// MSBs). Negative shift aborts. Result allocated on `allocator`. `val` is at
/// most 9 bytes (minimal i64 encoding) and byte ops preserve length, so the
/// u128 accumulator never overflows.
fn shiftBytes(allocator: std.mem.Allocator, op: u8, val: []const u8, shift: i64) error{ ScriptNumberError, OutOfMemory }![]u8 {
    if (shift < 0) return error.ScriptNumberError;
    const result = try allocator.alloc(u8, val.len);
    const n: usize = @intCast(shift);
    if (val.len == 0 or n == 0) {
        @memcpy(result, val);
        return result;
    }
    var num: u128 = 0;
    for (val) |byte| num = (num << 8) | @as(u128, byte);
    if (op == '<') {
        num = std.math.shl(u128, num, n);
        const bit_len: usize = val.len * 8;
        const mask: u128 = std.math.shl(u128, @as(u128, 1), bit_len) -% 1;
        num &= mask;
    } else {
        num = std.math.shr(u128, num, n);
    }
    var idx: usize = val.len;
    while (idx > 0) {
        idx -= 1;
        result[idx] = @intCast(num & 0xff);
        num = std.math.shr(u128, num, 8);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Binary operations
// ---------------------------------------------------------------------------

fn evalBinOp(allocator: std.mem.Allocator, op: []const u8, left: ANFValue, right: ANFValue, result_type: []const u8) error{ ScriptNumberError, NotModelled }!ANFValue {
    // Bytes operations
    if (std.mem.eql(u8, result_type, "bytes") or (left == .bytes and right == .bytes)) {
        return evalBytesBinOp(allocator, op, left, right);
    }

    const l = toInt(left);
    const r = toInt(right);

    // N-281 (sibling of N-163): refuse a sum/difference outside i64 rather
    // than wrap it (`+%`/`-%`).
    if (std.mem.eql(u8, op, "+")) return .{ .int = std.math.add(i64, l, r) catch return error.ScriptNumberError };
    if (std.mem.eql(u8, op, "-")) return .{ .int = std.math.sub(i64, l, r) catch return error.ScriptNumberError };
    // N-163: refuse a product outside i64 rather than wrap it.
    if (std.mem.eql(u8, op, "*")) return .{ .int = std.math.mul(i64, l, r) catch return error.ScriptNumberError };
    // N-102: OP_DIV / OP_MOD abort the script on a zero divisor, so there is no
    // post-state to compute. `minInt(i64) / -1` (2^63) is outside i64: refuse
    // it too. `minInt(i64) % -1` is 0 on chain.
    if (std.mem.eql(u8, op, "/")) {
        if (r == 0 or (l == std.math.minInt(i64) and r == -1)) return error.ScriptNumberError;
        return .{ .int = @divTrunc(l, r) };
    }
    if (std.mem.eql(u8, op, "%")) {
        if (r == 0) return error.ScriptNumberError;
        if (r == -1) return .{ .int = 0 };
        return .{ .int = @rem(l, r) };
    }
    if (std.mem.eql(u8, op, "==") or std.mem.eql(u8, op, "===")) return .{ .boolean = l == r };
    if (std.mem.eql(u8, op, "!=") or std.mem.eql(u8, op, "!==")) return .{ .boolean = l != r };
    if (std.mem.eql(u8, op, "<")) return .{ .boolean = l < r };
    if (std.mem.eql(u8, op, "<=")) return .{ .boolean = l <= r };
    if (std.mem.eql(u8, op, ">")) return .{ .boolean = l > r };
    if (std.mem.eql(u8, op, ">=")) return .{ .boolean = l >= r };
    if (std.mem.eql(u8, op, "&&")) return .{ .boolean = isTruthy(left) and isTruthy(right) };
    if (std.mem.eql(u8, op, "||")) return .{ .boolean = isTruthy(left) or isTruthy(right) };
    // Bitwise / shift: byte-array script-number semantics (see scriptNum*).
    if (std.mem.eql(u8, op, "&")) return .{ .int = try scriptNumBitwise('&', l, r) };
    if (std.mem.eql(u8, op, "|")) return .{ .int = try scriptNumBitwise('|', l, r) };
    if (std.mem.eql(u8, op, "^")) return .{ .int = try scriptNumBitwise('^', l, r) };
    if (std.mem.eql(u8, op, "<<")) return .{ .int = try scriptNumShift('<', l, r) };
    if (std.mem.eql(u8, op, ">>")) return .{ .int = try scriptNumShift('>', l, r) };

    // F-0161 (TS F-145): fail closed instead of inventing 0.
    return error.NotModelled;
}

fn evalBytesBinOp(allocator: std.mem.Allocator, op: []const u8, left: ANFValue, right: ANFValue) error{NotModelled}!ANFValue {
    const l_str = switch (left) {
        .bytes => |b| b,
        else => "",
    };
    const r_str = switch (right) {
        .bytes => |b| b,
        else => "",
    };

    if (std.mem.eql(u8, op, "+")) {
        // cat: concatenate hex strings
        const result = std.mem.concat(allocator, u8, &[_][]const u8{ l_str, r_str }) catch return .{ .bytes = "" };
        return .{ .bytes = result };
    }
    if (std.mem.eql(u8, op, "==") or std.mem.eql(u8, op, "===")) {
        // F-0626: OP_EQUAL compares bytes, so hex case must not matter.
        return .{ .boolean = std.ascii.eqlIgnoreCase(l_str, r_str) };
    }
    if (std.mem.eql(u8, op, "!=") or std.mem.eql(u8, op, "!==")) {
        return .{ .boolean = !std.ascii.eqlIgnoreCase(l_str, r_str) };
    }
    // F-0161 (TS F-145): fail closed instead of inventing "". ByteString
    // `& | ^` are not modelled here (nor in TS); they are refused too.
    return error.NotModelled;
}

/// F-0161: true when `evalUnaryOp` has an arm for `op`. Must list exactly the
/// operators `evalUnaryOp` handles (it keeps its non-error signature).
fn unaryOpModelled(op: []const u8, result_type: []const u8) bool {
    if (std.mem.eql(u8, result_type, "bytes")) return std.mem.eql(u8, op, "~");
    return std.mem.eql(u8, op, "-") or std.mem.eql(u8, op, "!") or std.mem.eql(u8, op, "~");
}

// ---------------------------------------------------------------------------
// Unary operations
// ---------------------------------------------------------------------------

fn evalUnaryOp(allocator: std.mem.Allocator, op: []const u8, operand: ANFValue, result_type: []const u8) ANFValue {
    if (std.mem.eql(u8, result_type, "bytes")) {
        // Bitwise NOT on bytes
        if (std.mem.eql(u8, op, "~")) {
            const hex = switch (operand) {
                .bytes => |b| b,
                else => return operand,
            };
            const raw_bytes = bsvz.primitives.hex.decode(allocator, hex) catch return .{ .bytes = "" };
            defer allocator.free(raw_bytes);
            const result = allocator.alloc(u8, raw_bytes.len) catch return .{ .bytes = "" };
            for (raw_bytes, 0..) |b, i| {
                result[i] = ~b;
            }
            const hex_out = allocator.alloc(u8, result.len * 2) catch {
                allocator.free(result);
                return .{ .bytes = "" };
            };
            _ = bsvz.primitives.hex.encodeLower(result, hex_out) catch {
                allocator.free(result);
                allocator.free(hex_out);
                return .{ .bytes = "" };
            };
            allocator.free(result);
            return .{ .bytes = hex_out };
        }
        return operand;
    }

    const val = toInt(operand);

    if (std.mem.eql(u8, op, "-")) return .{ .int = -%val };
    if (std.mem.eql(u8, op, "!")) return .{ .boolean = !isTruthy(operand) };
    // OP_INVERT flips the operand's minimal script-number bytes, not native ~n.
    if (std.mem.eql(u8, op, "~")) return .{ .int = scriptNumInvert(val) };

    return .{ .int = val };
}

// ---------------------------------------------------------------------------
// Built-in function calls
// ---------------------------------------------------------------------------

/// True when the compiled script for this math builtin ABORTS on these
/// operands: OP_DIV/OP_MOD by zero (`safediv`, `safemod`, `divmod`, `mulDiv`),
/// `pow`'s `OP_DUP 0 33 OP_WITHIN OP_VERIFY` exponent guard, `sqrt`'s
/// `n >= 0` guard and `log2`'s `n > 0` guard (N-103). (`sqrt`'s `n < 2^495`
/// guard is out of i64 reach.)
fn mathBuiltinAborts(func: []const u8, arg_names: []const []const u8, env: *const std.StringHashMap(ANFValue)) bool {
    const eql = std.mem.eql;
    if (eql(u8, func, "safediv") or eql(u8, func, "safemod") or eql(u8, func, "divmod")) {
        return toInt(getArg(arg_names, 1, env)) == 0;
    }
    if (eql(u8, func, "mulDiv")) return toInt(getArg(arg_names, 2, env)) == 0;
    if (eql(u8, func, "pow")) {
        const exp = toInt(getArg(arg_names, 1, env));
        return exp < 0 or exp > 32;
    }
    if (eql(u8, func, "sqrt")) return toInt(getArg(arg_names, 0, env)) < 0;
    if (eql(u8, func, "log2")) return toInt(getArg(arg_names, 0, env)) <= 0;
    return false;
}

/// N-163: true when this math builtin's (non-aborting) result lies outside
/// i64, so `evalCall` could only return a wrapped value. Checked after
/// `mathBuiltinAborts`, so divisors are non-zero and the `pow` exponent is in
/// 0..32 here.
fn mathBuiltinOverflowsI64(func: []const u8, arg_names: []const []const u8, env: *const std.StringHashMap(ANFValue)) bool {
    const eql = std.mem.eql;
    // F-0161 (N1): read for every builtin, before the name is matched, so a
    // ByteString argument of a non-numeric builtin (checkSig, sha256, ...) must
    // not count as a numeric read. The numeric builtins re-read through toInt.
    const a = toIntQuiet(getArg(arg_names, 0, env));
    const b = toIntQuiet(getArg(arg_names, 1, env));
    // N-281: `abs(minInt(i64))` has no i64 representation (`-minInt(i64)`
    // overflows); `evalCall`'s `-v` would panic (Debug/ReleaseSafe) or wrap
    // (ReleaseFast) rather than return the on-chain value.
    if (eql(u8, func, "abs")) return a == std.math.minInt(i64);
    // D12 BM-F7: gcd(minInt(i64), 0) / gcd(minInt, minInt) is 2^63.
    if (eql(u8, func, "gcd")) return gcdU64(a, b) > std.math.maxInt(i64);
    if (eql(u8, func, "pow")) {
        var result: i64 = 1;
        var i: i64 = 0;
        while (i < b) : (i += 1) result = std.math.mul(i64, result, a) catch return true;
        return false;
    }
    if (eql(u8, func, "mulDiv")) {
        const c = toInt(getArg(arg_names, 2, env));
        if (c == 0) return false;
        return std.math.cast(i64, @divTrunc(@as(i128, a) * b, c)) == null;
    }
    if (eql(u8, func, "percentOf")) {
        return std.math.cast(i64, @divTrunc(@as(i128, a) * b, 10000)) == null;
    }
    // F-0639: `safediv(minInt(i64), -1)` and `divmod(minInt(i64), -1)` are 2^63
    // on chain, outside i64; `evalCall`'s `@divTrunc` would panic (Debug,
    // ReleaseSafe) or wrap (ReleaseFast). The `/` operator refuses the same
    // case in `evalBinOp`. `safemod(minInt, -1)` is 0 (computed in
    // `evalCall` without `@rem`, which would trap) and needs no arm here.
    if (eql(u8, func, "safediv") or eql(u8, func, "divmod")) {
        return a == std.math.minInt(i64) and b == -1;
    }
    return false;
}

/// F-274: `left`/`right` compile to an OP_SPLIT-based script that ABORTS
/// whenever the computed split position is outside `[0, size(data)]` --
/// `left` splits at `length` directly, `right` splits at
/// `size(data) - length` (05-stack-lower.ts: BUILTIN_OPCODES.left,
/// lowerRight). A negative or past-the-end `length` must abort, never return
/// a clamped value.
///
/// N-171 (sibling of F-274): `split` is a bare OP_SPLIT and binds the RIGHT
/// half -- same bound, `index` in place of `length`.
///
/// R67: `substr` compiles to `<data> <start> OP_SPLIT OP_NIP <length>
/// OP_SPLIT OP_DROP` -- TWO chained OP_SPLITs, the second against the
/// REMAINDER `size(data) - start`. It ABORTS whenever `start` is outside
/// [0, size(data)] or `length` is outside [0, size(data) - start], which
/// collapses to: start<0, length<0, or start+length>size(data). `substr`
/// used to be excluded here because its one caller via `extractScriptCode`
/// (`FungibleToken#merge`) got an empty dummy scriptCode, turning a
/// realistic `substr(sc, ...)` into a POSITIVE overflow this check would
/// have to reject. `extractScriptCode` now returns the contract's own REAL
/// codePart (`sdk_contract.zig`'s call path, via `MockEnv.script_code_hex`),
/// so `substr` can be fully abort-faithful too.
fn splitBuiltinAborts(func: []const u8, arg_names: []const []const u8, env: *const std.StringHashMap(ANFValue)) bool {
    const eql = std.mem.eql;
    if (eql(u8, func, "left") or eql(u8, func, "right") or eql(u8, func, "split")) {
        // F-0639: compared in bytes, not hex characters: `length * 2` and
        // `(start + length) * 2` overflowed i64 for a caller-supplied length
        // near 2^62, panicking (Debug/ReleaseSafe) or wrapping to "in range"
        // (ReleaseFast) so the slice in `evalCall` read out of bounds.
        const size: i64 = @intCast(asHex(getArg(arg_names, 0, env)).len / 2);
        const length = toInt(getArg(arg_names, 1, env));
        return length < 0 or length > size;
    }
    if (eql(u8, func, "substr")) {
        const size: i64 = @intCast(asHex(getArg(arg_names, 0, env)).len / 2);
        const start = toInt(getArg(arg_names, 1, env));
        const length = toInt(getArg(arg_names, 2, env));
        return start < 0 or length < 0 or start > size or length > size - start;
    }
    // F-1420: `data[i]` needs a byte AT `i`, so the length itself is out.
    if (eql(u8, func, "__array_access")) {
        const size: i64 = @intCast(asHex(getArg(arg_names, 0, env)).len / 2);
        const index = toInt(getArg(arg_names, 1, env));
        return index < 0 or index >= size;
    }
    return false;
}

/// D12 BM-F1 / BM-F5 / reverseBytes: true when the byte builtin's compiled
/// script aborts on these operands, or (bin2num) its value is outside the i64
/// this interpreter represents. Refused rather than given an invented value.
fn bytesBuiltinAborts(func: []const u8, arg_names: []const []const u8, env: *const std.StringHashMap(ANFValue)) bool {
    const eql = std.mem.eql;
    if (eql(u8, func, "num2bin") or eql(u8, func, "int2str")) {
        const width = toInt(getArg(arg_names, 1, env));
        if (width < 0) return true;
        var buf: [9]u8 = undefined;
        const enc = scriptNumEncode(toInt(getArg(arg_names, 0, env)), &buf);
        return @as(i64, @intCast(enc.len)) > width;
    }
    if (eql(u8, func, "reverseBytes")) return asHex(getArg(arg_names, 0, env)).len / 2 > 520;
    if (eql(u8, func, "bin2num") or eql(u8, func, "unpack")) return bin2numInt(asHex(getArg(arg_names, 0, env))) == null;
    return false;
}

fn evalCall(
    allocator: std.mem.Allocator,
    func: []const u8,
    arg_names: []const []const u8,
    env: *const std.StringHashMap(ANFValue),
    real_crypto: ?*const RealCryptoCtx,
    mock_env: ?*const MockEnv,
) error{NotModelled}!ANFValue {
    // Crypto — mocked unless real_crypto context is present.
    if (std.mem.eql(u8, func, "checkSig")) {
        if (real_crypto) |rc| {
            const sig_val = getArg(arg_names, 0, env);
            const pk_val = getArg(arg_names, 1, env);
            return .{ .boolean = verifyEcdsaReal(allocator, sig_val, pk_val, rc.sighash) };
        }
        return .{ .boolean = true };
    }
    if (std.mem.eql(u8, func, "checkMultiSig")) {
        if (real_crypto) |rc| {
            const sigs_val = getArg(arg_names, 0, env);
            const pks_val = getArg(arg_names, 1, env);
            // Not reached in real-crypto mode: the call-binding site runs
            // `verifyMultiSigReal` itself and turns its abort (null) into
            // error.ScriptNumberError. Kept total for safety.
            return .{ .boolean = verifyMultiSigReal(allocator, sigs_val, pks_val, rc.sighash) orelse false };
        }
        return .{ .boolean = true };
    }
    // On-chain mode answers it at the call-binding site.
    if (std.mem.eql(u8, func, "checkPreimage")) return .{ .boolean = true };

    // Assert — skip
    if (std.mem.eql(u8, func, "assert")) return anf_none;

    // On-chain-only — skip
    if (std.mem.eql(u8, func, "buildChangeOutput")) return anf_none;
    if (std.mem.eql(u8, func, "computeStateOutput")) return anf_none;
    // Compiler scaffolding / prologue calls whose none is the right off-chain
    // answer (the TS A-3 carve-out). These used to reach the none fallthrough
    // at the end; F-0161 turned that into a refusal, so they are named here.
    if (std.mem.eql(u8, func, "super")) return anf_none;
    if (std.mem.eql(u8, func, "extractSigHashType")) return anf_none;

    // Crypto — real hashes
    if (std.mem.eql(u8, func, "sha256")) return hashFn(allocator, "sha256", getArg(arg_names, 0, env));
    if (std.mem.eql(u8, func, "hash256")) return hashFn(allocator, "hash256", getArg(arg_names, 0, env));
    if (std.mem.eql(u8, func, "hash160")) return hashFn(allocator, "hash160", getArg(arg_names, 0, env));
    if (std.mem.eql(u8, func, "ripemd160")) return hashFn(allocator, "ripemd160", getArg(arg_names, 0, env));

    // Math builtins
    if (std.mem.eql(u8, func, "abs")) {
        const v = toInt(getArg(arg_names, 0, env));
        return .{ .int = if (v < 0) -v else v };
    }
    if (std.mem.eql(u8, func, "min")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = if (a < b) a else b };
    }
    if (std.mem.eql(u8, func, "max")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = if (a > b) a else b };
    }
    if (std.mem.eql(u8, func, "within")) {
        const x = toInt(getArg(arg_names, 0, env));
        const lo = toInt(getArg(arg_names, 1, env));
        const hi = toInt(getArg(arg_names, 2, env));
        return .{ .boolean = x >= lo and x < hi };
    }
    if (std.mem.eql(u8, func, "safediv")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = if (b == 0) 0 else @divTrunc(a, b) };
    }
    if (std.mem.eql(u8, func, "safemod")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        // F-0639: `x % -1` is 0 for every x, and `@rem(minInt, -1)` is a
        // bare `srem` that traps on x86_64 (idiv #DE, SIGFPE) in every build
        // mode. `evalBinOp`'s `%` guards the same case.
        return .{ .int = if (b == 0 or b == -1) 0 else @rem(a, b) };
    }
    if (std.mem.eql(u8, func, "clamp")) {
        const v = toInt(getArg(arg_names, 0, env));
        const lo = toInt(getArg(arg_names, 1, env));
        const hi = toInt(getArg(arg_names, 2, env));
        // The script is `OP_MAX` then `OP_MIN`: min(max(v, lo), hi), so with
        // lo > hi, hi wins (N-030).
        return .{ .int = @min(@max(v, lo), hi) };
    }
    if (std.mem.eql(u8, func, "sign")) {
        const v = toInt(getArg(arg_names, 0, env));
        return .{ .int = if (v > 0) 1 else if (v < 0) -1 else 0 };
    }
    if (std.mem.eql(u8, func, "pow")) {
        const base = toInt(getArg(arg_names, 0, env));
        const exp = toInt(getArg(arg_names, 1, env));
        if (exp < 0) return .{ .int = 0 };
        var result: i64 = 1;
        var i: i64 = 0;
        while (i < exp) : (i += 1) {
            result *%= base;
        }
        return .{ .int = result };
    }
    if (std.mem.eql(u8, func, "sqrt")) {
        const v = toInt(getArg(arg_names, 0, env));
        if (v <= 0) return .{ .int = 0 };
        // Newton in i128, so `x + 1` cannot overflow at v = maxInt(i64)
        // (sqrt(2^63 - 1) is 3037000499 on-chain; N-030).
        const w: i128 = v;
        var x: i128 = w;
        var y: i128 = @divTrunc(x + 1, 2);
        while (y < x) {
            x = y;
            y = @divTrunc(x + @divTrunc(w, x), 2);
        }
        return .{ .int = @intCast(x) };
    }
    if (std.mem.eql(u8, func, "gcd")) {
        // D12 BM-F7: magnitudes in u64, so gcd(minInt(i64), x) no longer
        // panics on `-a`; a result of 2^63 is refused by
        // mathBuiltinOverflowsI64 before this runs.
        const g = gcdU64(toInt(getArg(arg_names, 0, env)), toInt(getArg(arg_names, 1, env)));
        return .{ .int = @intCast(g) };
    }
    if (std.mem.eql(u8, func, "divmod")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        if (b == 0) return .{ .int = 0 };
        return .{ .int = @divTrunc(a, b) };
    }
    if (std.mem.eql(u8, func, "log2")) {
        const v = toInt(getArg(arg_names, 0, env));
        if (v <= 0) return .{ .int = 0 };
        var bits: i64 = 0;
        var x = v;
        while (x > 1) {
            x >>= 1;
            bits += 1;
        }
        return .{ .int = bits };
    }
    if (std.mem.eql(u8, func, "bool")) {
        // GK-BUG-010: `bool(x): boolean` in runar-lang, so `.boolean` --
        // a boolean state field assigned from it must serialize as one.
        return .{ .boolean = isTruthy(getArg(arg_names, 0, env)) };
    }
    if (std.mem.eql(u8, func, "mulDiv")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        const c = toInt(getArg(arg_names, 2, env));
        if (c == 0) return .{ .int = 0 };
        // N-163: i128 product, so an intermediate past i64 is exact.
        return .{ .int = @intCast(@divTrunc(@as(i128, a) * b, c)) };
    }
    if (std.mem.eql(u8, func, "percentOf")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = @intCast(@divTrunc(@as(i128, a) * b, 10000)) };
    }

    // Byte operations
    if (std.mem.eql(u8, func, "cat")) {
        const a_hex = asHex(getArg(arg_names, 0, env));
        const b_hex = asHex(getArg(arg_names, 1, env));
        const result = std.mem.concat(allocator, u8, &[_][]const u8{ a_hex, b_hex }) catch return .{ .bytes = "" };
        return .{ .bytes = result };
    }
    if (std.mem.eql(u8, func, "len")) {
        const hex = asHex(getArg(arg_names, 0, env));
        return .{ .int = @intCast(hex.len / 2) };
    }
    // R67: bounds already verified by `splitBuiltinAborts` above.
    if (std.mem.eql(u8, func, "substr")) {
        const hex = asHex(getArg(arg_names, 0, env));
        const start: usize = @intCast(toInt(getArg(arg_names, 1, env)));
        const length: usize = @intCast(toInt(getArg(arg_names, 2, env)));
        const result = allocator.dupe(u8, hex[start * 2 .. start * 2 + length * 2]) catch return .{ .bytes = "" };
        return .{ .bytes = result };
    }
    // F-1420: `data[i]`, the unsigned value of one byte. Bounds already
    // verified by `splitBuiltinAborts` above.
    if (std.mem.eql(u8, func, "__array_access")) {
        const hex = asHex(getArg(arg_names, 0, env));
        const at: usize = @as(usize, @intCast(toInt(getArg(arg_names, 1, env)))) * 2;
        return .{ .int = std.fmt.parseInt(u8, hex[at .. at + 2], 16) catch return error.NotModelled };
    }
    if (std.mem.eql(u8, func, "split")) {
        // `split(data, index)` binds the RIGHT half -- the bytes from `index`
        // onwards. OP_SPLIT leaves both halves on the stack, but the builtin is
        // single-valued and the compiler NIPs the left half away
        // (`OP_SPLIT OP_NIP`); `left(data, index)` is the other side of the cut.
        //
        // This returned the LEFT half, under a comment claiming the second
        // result lives "in a separate binding". No such binding exists and no
        // surface can name one, so an artifact run here and then spent on-chain
        // took two different branches for every contract that splits.
        // `sdk_anf_interpreter_split_test.zig` is the guard.
        //
        // N-171: bounds already verified by `splitBuiltinAborts` above.
        const hex = asHex(getArg(arg_names, 0, env));
        const pos: usize = @intCast(toInt(getArg(arg_names, 1, env)));
        const result = allocator.dupe(u8, hex[pos * 2 ..]) catch return .{ .bytes = "" };
        return .{ .bytes = result };
    }
    if (std.mem.eql(u8, func, "left")) {
        // Bounds already verified by `splitBuiltinAborts` above.
        const hex = asHex(getArg(arg_names, 0, env));
        const length: usize = @intCast(toInt(getArg(arg_names, 1, env)));
        const result = allocator.dupe(u8, hex[0 .. length * 2]) catch return .{ .bytes = "" };
        return .{ .bytes = result };
    }
    if (std.mem.eql(u8, func, "right")) {
        // Bounds already verified by `splitBuiltinAborts` above.
        const hex = asHex(getArg(arg_names, 0, env));
        const length: usize = @intCast(toInt(getArg(arg_names, 1, env)));
        const result = allocator.dupe(u8, hex[hex.len - length * 2 ..]) catch return .{ .bytes = "" };
        return .{ .bytes = result };
    }
    if (std.mem.eql(u8, func, "reverseBytes")) {
        const hex = asHex(getArg(arg_names, 0, env));
        if (hex.len == 0) return .{ .bytes = "" };
        const result = allocator.alloc(u8, hex.len) catch return .{ .bytes = "" };
        const num_bytes = hex.len / 2;
        var i: usize = 0;
        while (i < num_bytes) : (i += 1) {
            const src_pos = (num_bytes - 1 - i) * 2;
            result[i * 2] = hex[src_pos];
            result[i * 2 + 1] = hex[src_pos + 1];
        }
        return .{ .bytes = result };
    }
    // D12 BM-F4: int2str compiles to OP_NUM2BIN, exactly like num2bin.
    if (std.mem.eql(u8, func, "num2bin") or std.mem.eql(u8, func, "int2str")) {
        const n = toInt(getArg(arg_names, 0, env));
        const byte_len: usize = @intCast(@max(0, toInt(getArg(arg_names, 1, env))));
        return num2binHex(allocator, n, byte_len);
    }
    // #320: OP_BIN2NUM OP_SIZE OP_NUM2BIN, the minimal encoding of the value.
    if (std.mem.eql(u8, func, "pack")) {
        const n = toInt(getArg(arg_names, 0, env));
        var buf: [9]u8 = undefined;
        return num2binHex(allocator, n, scriptNumEncode(n, &buf).len);
    }
    if (std.mem.eql(u8, func, "bin2num") or std.mem.eql(u8, func, "unpack")) {
        const hex = asHex(getArg(arg_names, 0, env));
        return .{ .int = bin2numInt(hex) orelse 0 }; // out of range refused by bytesBuiltinAborts
    }

    // Baby Bear field arithmetic (p = 2013265921)
    const bb_p: i64 = 2013265921;
    if (std.mem.eql(u8, func, "bbFieldAdd")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = @rem(@rem(a, bb_p) + @rem(b, bb_p) + bb_p, bb_p) };
    }
    if (std.mem.eql(u8, func, "bbFieldSub")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = @rem(@rem(a, bb_p) - @rem(b, bb_p) + bb_p, bb_p) };
    }
    if (std.mem.eql(u8, func, "bbFieldMul")) {
        const a = toInt(getArg(arg_names, 0, env));
        const b = toInt(getArg(arg_names, 1, env));
        return .{ .int = @rem(@rem(a, bb_p) *% @rem(b, bb_p), bb_p) };
    }
    if (std.mem.eql(u8, func, "bbFieldInv")) {
        const a = toInt(getArg(arg_names, 0, env));
        // Fermat's little theorem: a^(p-2) mod p
        return .{ .int = modPow(a, bb_p - 2, bb_p) };
    }

    // Merkle root: modelled for merkleRootSha256 (TS parity). merkleRootHash256
    // is not modelled (TS refuses it too) and falls through to the refusal; it
    // used to return 32 zero bytes.
    if (std.mem.eql(u8, func, "merkleRootSha256")) {
        return computeMerkleRootSha256(allocator, arg_names, env);
    }

    // Preimage intrinsics — surface MockEnv overrides if present, else
    // legacy stubs. `extractAmount` is treated as a bytes-shaped output by
    // the legacy stub but the TS reference returns it as a bigint; we
    // preserve the existing Zig stub shape for `extractAmount` so existing
    // callers don't regress, while exposing the MockEnv override path for
    // `extractOutputHash` / `extractLocktime` which the intent intrinsic
    // desugars actually consume.
    if (std.mem.eql(u8, func, "extractOutputHash")) {
        if (mock_env) |me| {
            if (me.output_hash_hex) |h| return .{ .bytes = h };
        }
        return .{ .bytes = "0000000000000000000000000000000000000000000000000000000000000000" };
    }
    if (std.mem.eql(u8, func, "extractAmount")) {
        // F-024 (R14): an integer `txPreimage` is the caller-supplied input amount.
        const pre = getArg(arg_names, 0, env);
        if (pre == .int) return pre;
        if (mock_env) |me| return .{ .int = me.amount };
        return .{ .bytes = "0000000000000000000000000000000000000000000000000000000000000000" };
    }
    if (std.mem.eql(u8, func, "extractLocktime")) {
        if (mock_env) |me| return .{ .int = me.locktime };
        return .{ .int = 0 };
    }
    if (std.mem.eql(u8, func, "extractVersion")) {
        if (mock_env) |me| return .{ .int = me.version };
        return .{ .int = 1 };
    }
    if (std.mem.eql(u8, func, "extractSequence")) {
        if (mock_env) |me| return .{ .int = me.sequence };
        return .{ .int = 0xfffffffe };
    }
    if (std.mem.eql(u8, func, "extractHashPrevouts")) {
        if (mock_env) |me| {
            if (me.hash_prevouts_hex) |h| return .{ .bytes = h };
        }
        return .{ .bytes = "0000000000000000000000000000000000000000000000000000000000000000" };
    }
    if (std.mem.eql(u8, func, "extractHashSequence")) {
        if (mock_env) |me| {
            if (me.hash_sequence_hex) |h| return .{ .bytes = h };
        }
        return .{ .bytes = "0000000000000000000000000000000000000000000000000000000000000000" };
    }
    // D12 D2: the spent outpoint the call builds (sdk_contract.zig supplies
    // it via MockEnv.outpoint_hex); 36 zero bytes for a bare probe.
    if (std.mem.eql(u8, func, "extractOutpoint")) {
        if (mock_env) |me| {
            if (me.outpoint_hex) |h| return .{ .bytes = h };
        }
        return .{ .bytes = "00" ** 36 };
    }
    // R67: the contract's own real codePart when the caller supplied it via
    // `MockEnv.script_code_hex` -- sdk_contract.zig's call path always
    // supplies it now. Falls back to the historical empty dummy for a bare
    // `computeNewStateAndDataOutputs` call with no MockEnv (e.g. a
    // hand-built ANF probe in a test).
    if (std.mem.eql(u8, func, "extractScriptCode")) {
        if (mock_env) |me| {
            if (me.script_code_hex) |h| return .{ .bytes = h };
        }
        return .{ .bytes = "" };
    }

    // F-0161 (TS A-3 / F-145): FAIL CLOSED. This returned none, so a state
    // field or output derived from an unmodelled builtin (EC, NIST
    // P-256/P-384, SLH-DSA, WOTS, BLAKE3, ...) was silently wrong.
    return error.NotModelled;
}

fn evalMethodCall(
    allocator: std.mem.Allocator,
    method_name: []const u8,
    arg_names: []const []const u8,
    env: *std.StringHashMap(ANFValue),
    state_delta: *std.StringHashMap(ANFValue),
    data_outputs: *std.ArrayList(DataOutputEntry),
    raw_outputs: *std.ArrayList(DataOutputEntry),
    anf: *const ANFProgram,
    eval_ctx: EvalCtx,
    binding_name: []const u8,
) error{ OutOfMemory, AssertionFailure, MissingWitness, ScriptNumberError, NotModelled }!ANFValue {
    // Find the private method
    for (anf.methods) |*m| {
        if (!m.is_public and std.mem.eql(u8, m.name, method_name)) {
            // Build method env: copy property values
            var method_env = std.StringHashMap(ANFValue).init(allocator);
            defer method_env.deinit();

            for (anf.properties) |prop| {
                if (env.get(prop.name)) |val| {
                    try method_env.put(prop.name, val);
                }
            }
            // A helper reads `this.txPreimage` as `load_prop txPreimage`, but
            // it is not a property, so carry the caller's binding (the F-024
            // integer input amount) or `extractAmount` in the helper answers
            // the placeholder (ports #172).
            if (env.get("txPreimage")) |val| {
                try method_env.put("txPreimage", val);
            }

            // Map method params to passed args. F-0202: the method's binding
            // names are scoped to its own body, so it gets its OWN byte-op side
            // map, never the caller's; the raw stack bytes of each argument
            // cross the boundary under the parameter's name.
            var method_script_bytes = std.StringHashMap([]const u8).init(allocator);
            defer method_script_bytes.deinit();
            // F-0488: so do the bytes of each property, in both directions.
            try copyPropertyScriptBytes(anf, eval_ctx.script_bytes, &method_script_bytes);
            for (m.params, 0..) |param, i| {
                if (i < arg_names.len) {
                    const val = env.get(arg_names[i]) orelse anf_none;
                    const slot = try paramSlot(allocator, anf, param.name);
                    try method_env.put(slot, val);
                    if (eval_ctx.script_bytes.get(arg_names[i])) |raw| {
                        try method_script_bytes.put(slot, raw);
                    } else {
                        _ = method_script_bytes.remove(slot);
                    }
                }
            }

            // Execute the method body — propagate strict + MockEnv so nested
            // private-method asserts (and overrides) also apply, with the
            // method's own byte-op side map.
            const method_ctx: EvalCtx = .{
                .strict = eval_ctx.strict,
                .mock_env = eval_ctx.mock_env,
                .script_bytes = &method_script_bytes,
                // Share the caller's source-ordered output list (finding G1) so
                // add_output / add_raw_output inside a private method append in
                // the same interleaved source order the compiler folds.
                .ordered_outputs = eval_ctx.ordered_outputs,
            };
            try evalBindings(allocator, m.body, &method_env, state_delta, data_outputs, raw_outputs, anf, method_ctx);

            // The call's value IS the helper's last binding: carry its raw bytes
            // out, or clear a stale entry under this binding's name.
            const returned: ?[]const u8 = if (m.body.len > 0)
                method_script_bytes.get(m.body[m.body.len - 1].name)
            else
                null;
            if (returned) |raw| {
                try eval_ctx.script_bytes.put(binding_name, raw);
            } else {
                _ = eval_ctx.script_bytes.remove(binding_name);
            }

            // Propagate property changes back
            try copyPropertyScriptBytes(anf, &method_script_bytes, eval_ctx.script_bytes);
            for (anf.properties) |prop| {
                if (method_env.get(prop.name)) |val| {
                    try env.put(prop.name, val);
                }
            }

            // Return last binding's value
            if (m.body.len > 0) {
                return method_env.get(m.body[m.body.len - 1].name) orelse anf_none;
            }
            return anf_none;
        }
    }
    // F-0161 (TS F-145): fail closed. No private method of that name exists in
    // the ANF, so its return value and any state it would mutate are unknown.
    return error.NotModelled;
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

/// D16: `sha256Compress(state, block)` as the compiled script computes it.
/// `error.ScriptNumberError` where the script refuses: a state that is not 32
/// bytes or a block that is not 64 (the shared diagnostics read
/// "sha256Compress: ..." elsewhere).
fn sha256CompressVal(allocator: std.mem.Allocator, state_v: ANFValue, block_v: ANFValue) error{ OutOfMemory, ScriptNumberError }!ANFValue {
    const state_hex = switch (state_v) {
        .bytes => |b| b,
        else => return error.ScriptNumberError,
    };
    const block_hex = switch (block_v) {
        .bytes => |b| b,
        else => return error.ScriptNumberError,
    };
    const state = bsvz.primitives.hex.decode(allocator, state_hex) catch return error.ScriptNumberError;
    defer allocator.free(state);
    const block = bsvz.primitives.hex.decode(allocator, block_hex) catch return error.ScriptNumberError;
    defer allocator.free(block);
    if (state.len != 32) return error.ScriptNumberError;
    if (block.len != 64) return error.ScriptNumberError;

    var out: [32]u8 = undefined;
    runar_builtins.sha256CompressBlock(&out, state, block);
    const hex_out = try allocator.alloc(u8, 64);
    _ = bsvz.primitives.hex.encodeLower(&out, hex_out) catch return error.OutOfMemory;
    return .{ .bytes = hex_out };
}

/// F-0712: `verifyWOTS` (the legacy, non-RFC WOTS+) as the compiled script
/// computes it. `error.ScriptNumberError` where the script ABORTS: a public key
/// shorter than the 32-byte OP_SPLIT, or a signature that is not exactly 2144
/// bytes (R-135 OP_SIZE / OP_EQUALVERIFY). Otherwise the verdict is OP_EQUAL of
/// the recomputed root against pk[32..], so a key of any other length (at
/// least 32) is a plain false, which is what `runar_builtins.verifyWOTS`
/// answers for it. A non-hex operand is refused (NotModelled).
fn verifyWotsVal(allocator: std.mem.Allocator, msg_v: ANFValue, sig_v: ANFValue, pk_v: ANFValue) error{ OutOfMemory, ScriptNumberError, NotModelled }!ANFValue {
    const msg_hex = switch (msg_v) {
        .bytes => |b| b,
        else => return error.NotModelled,
    };
    const sig_hex = switch (sig_v) {
        .bytes => |b| b,
        else => return error.NotModelled,
    };
    const pk_hex = switch (pk_v) {
        .bytes => |b| b,
        else => return error.NotModelled,
    };
    const msg = bsvz.primitives.hex.decode(allocator, msg_hex) catch return error.NotModelled;
    defer allocator.free(msg);
    const sig = bsvz.primitives.hex.decode(allocator, sig_hex) catch return error.NotModelled;
    defer allocator.free(sig);
    const pk = bsvz.primitives.hex.decode(allocator, pk_hex) catch return error.NotModelled;
    defer allocator.free(pk);
    if (pk.len < 32) return error.ScriptNumberError;
    if (sig.len != 67 * 32) return error.ScriptNumberError;
    return .{ .boolean = runar_builtins.verifyWOTS(msg, sig, pk) };
}

/// D11: `sha256Finalize(state, remaining, msgBitLen)` as the compiled script
/// computes it. `error.ScriptNumberError` where the script refuses: a state
/// that is not 32 bytes, more than 119 remaining bytes, or msgBitLen outside
/// [0, 2^64) or not 8 * len(remaining) plus a multiple of 512 (the shared
/// diagnostics read "sha256Finalize: ..." elsewhere).
fn sha256FinalizeVal(allocator: std.mem.Allocator, state_v: ANFValue, remaining_v: ANFValue, bit_len_v: ANFValue) error{ OutOfMemory, ScriptNumberError }!ANFValue {
    const state_hex = switch (state_v) {
        .bytes => |b| b,
        else => return error.ScriptNumberError,
    };
    const remaining_hex = switch (remaining_v) {
        .bytes => |b| b,
        else => return error.ScriptNumberError,
    };
    const bit_len: u64 = switch (bit_len_v) {
        .int => |n| std.math.cast(u64, n) orelse return error.ScriptNumberError,
        .wide => |digits| std.fmt.parseInt(u64, digits, 10) catch return error.ScriptNumberError,
        else => return error.ScriptNumberError,
    };
    const state = bsvz.primitives.hex.decode(allocator, state_hex) catch return error.ScriptNumberError;
    defer allocator.free(state);
    const remaining = bsvz.primitives.hex.decode(allocator, remaining_hex) catch return error.ScriptNumberError;
    defer allocator.free(remaining);
    if (state.len != 32) return error.ScriptNumberError;
    if (remaining.len > 119) return error.ScriptNumberError;
    // F-0389: 512*k + 8*len(remaining), k >= 0.
    const tail_bits: u64 = remaining.len * 8;
    if (bit_len < tail_bits or (bit_len - tail_bits) % 512 != 0) return error.ScriptNumberError;

    const blocks: usize = if (remaining.len + 1 + 8 <= 64) 1 else 2;
    var padded = [_]u8{0} ** 128;
    @memcpy(padded[0..remaining.len], remaining);
    padded[remaining.len] = 0x80;
    std.mem.writeInt(u64, padded[blocks * 64 - 8 .. blocks * 64][0..8], bit_len, .big);

    var out: [32]u8 = undefined;
    @memcpy(&out, state);
    for (0..blocks) |i| {
        var next: [32]u8 = undefined;
        runar_builtins.sha256CompressBlock(&next, &out, padded[i * 64 .. (i + 1) * 64]);
        out = next;
    }
    const hex_out = try allocator.alloc(u8, 64);
    _ = bsvz.primitives.hex.encodeLower(&out, hex_out) catch return error.OutOfMemory;
    return .{ .bytes = hex_out };
}

fn hashFn(allocator: std.mem.Allocator, name: []const u8, input: ANFValue) ANFValue {
    const hex_str = switch (input) {
        .bytes => |b| b,
        else => return .{ .bytes = "" },
    };

    // Decode hex to bytes
    const bytes = bsvz.primitives.hex.decode(allocator, hex_str) catch return .{ .bytes = "" };
    defer allocator.free(bytes);

    if (std.mem.eql(u8, name, "sha256")) {
        var hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &hash, .{});
        const result = allocator.alloc(u8, 64) catch return .{ .bytes = "" };
        _ = bsvz.primitives.hex.encodeLower(&hash, result) catch {
            allocator.free(result);
            return .{ .bytes = "" };
        };
        return .{ .bytes = result };
    }

    if (std.mem.eql(u8, name, "hash256")) {
        // hash256 = SHA256(SHA256(data))
        var first: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &first, .{});
        var second: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&first, &second, .{});
        const result = allocator.alloc(u8, 64) catch return .{ .bytes = "" };
        _ = bsvz.primitives.hex.encodeLower(&second, result) catch {
            allocator.free(result);
            return .{ .bytes = "" };
        };
        return .{ .bytes = result };
    }

    if (std.mem.eql(u8, name, "hash160")) {
        // hash160 = RIPEMD160(SHA256(data))
        const h = bsvz.crypto.hash.hash160(bytes);
        const result = allocator.alloc(u8, 40) catch return .{ .bytes = "" };
        _ = bsvz.primitives.hex.encodeLower(&h.bytes, result) catch {
            allocator.free(result);
            return .{ .bytes = "" };
        };
        return .{ .bytes = result };
    }

    if (std.mem.eql(u8, name, "ripemd160")) {
        const h = bsvz.crypto.hash.ripemd160(bytes);
        const result = allocator.alloc(u8, 40) catch return .{ .bytes = "" };
        _ = bsvz.primitives.hex.encodeLower(&h.bytes, result) catch {
            allocator.free(result);
            return .{ .bytes = "" };
        };
        return .{ .bytes = result };
    }

    return .{ .bytes = "" };
}

// ---------------------------------------------------------------------------
// Real ECDSA / preimage verification (used by executeOnChainAuthoritative)
// ---------------------------------------------------------------------------

/// N-197: why `OP_CHECKSIG` would ABORT the whole script on these operands, or
/// `null` when it would run and push a boolean. Mirrors `@bsv/sdk` `Spend`'s
/// `checkSignatureEncoding` then `checkPublicKeyEncoding` (version-1 rules): a
/// non-empty signature must be strict DER (BIP66) with a low S; the public key
/// -- checked even when the signature is empty -- must be 33 bytes behind
/// 0x02/0x03 or 65 bytes behind 0x04 and decode to a curve point. An empty
/// signature, or a well-formed one that does not verify, is not an encoding
/// abort (`Spend` has no NULLFAIL; it pushes false); the `checkSig` call site
/// applies NULLFAIL after verification (N-198). A non-empty signature is in
/// checksig format, DER followed by exactly one sighash-type byte, as `Spend`
/// requires: bare DER with no sighash byte aborts (N-255).
/// Operands that are not hex bytes at all are left to `verifyEcdsaReal`.
fn checkSigEncodingError(allocator: std.mem.Allocator, sig_val: ANFValue, pk_val: ANFValue) ?[]const u8 {
    const sig_hex = switch (sig_val) {
        .bytes => |b| b,
        else => return null,
    };
    const pk_hex = switch (pk_val) {
        .bytes => |b| b,
        else => return null,
    };
    const sig = bsvz.primitives.hex.decode(allocator, sig_hex) catch return null;
    defer allocator.free(sig);
    const pk = bsvz.primitives.hex.decode(allocator, pk_hex) catch return null;
    defer allocator.free(pk);
    if (sig.len > 0) {
        if (sig.len < 2 or sig.len != @as(usize, sig[1]) + 3) return "the signature is not strict DER";
        const der = sig[0 .. sig.len - 1];
        if (!der_mod.isStrictDerSignature(der)) return "the signature is not strict DER";
        const r_len: usize = der[3];
        const s_bytes = der[6 + r_len ..];
        var i: usize = 0;
        while (i < s_bytes.len and s_bytes[i] == 0) : (i += 1) {}
        const s_min = s_bytes[i..];
        const half_n = [32]u8{
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
        };
        const low_s = s_min.len > 0 and (s_min.len < 32 or
            (s_min.len == 32 and std.mem.order(u8, s_min, &half_n) != .gt));
        if (!low_s) return "the signature does not have a low S value";
    }
    const shape_ok = pk.len > 0 and (((pk[0] == 0x02 or pk[0] == 0x03) and pk.len == 33) or
        (pk[0] == 0x04 and pk.len == 65));
    if (!shape_ok) return "the public key is not a 33-byte compressed or 65-byte uncompressed key";
    _ = std.crypto.ecc.Secp256k1.fromSec1(pk) catch return "the public key is not a point on secp256k1";
    return null;
}

/// Verify an ECDSA signature against a sighash digest using bsvz's
/// secp256k1 primitives. The pubkey must be SEC1-encoded
/// (compressed 33 bytes or uncompressed 65 bytes); the signature is DER
/// (with optional trailing sighash type byte stripped). Returns false on
/// any decode error so the enclosing assert fires. The `checkSig` call site
/// first applies `checkSigEncodingError` and aborts on a malformed encoding,
/// as `OP_CHECKSIG` does (N-197); so does `checkMultiSig`, per examined pair
/// (N-259).
fn verifyEcdsaReal(
    allocator: std.mem.Allocator,
    sig_val: ANFValue,
    pk_val: ANFValue,
    sighash: [32]u8,
) bool {
    const sig_hex = switch (sig_val) {
        .bytes => |b| b,
        else => return false,
    };
    const pk_hex = switch (pk_val) {
        .bytes => |b| b,
        else => return false,
    };
    const sig_bytes = bsvz.primitives.hex.decode(allocator, sig_hex) catch return false;
    defer allocator.free(sig_bytes);
    const pk_bytes = bsvz.primitives.hex.decode(allocator, pk_hex) catch return false;
    defer allocator.free(pk_bytes);

    // Strip optional trailing sighash type byte from a DER+hashtype blob.
    var der_slice = sig_bytes;
    if (der_slice.len >= 2 and der_slice[0] == 0x30) {
        const declared: usize = @as(usize, der_slice[1]) + 2;
        if (der_slice.len == declared + 1) {
            der_slice = der_slice[0..declared];
        }
    }

    // F-242: strict DER (BIP66), as OP_CHECKSIG on a node. bsvz's relaxed
    // reader alone strips leading zeros and ignores trailing bytes.
    if (!der_mod.isStrictDerSignature(der_slice)) return false;
    return bsvz.crypto.verifyDigest256RelaxedSec1(pk_bytes, sighash, der_slice) catch false;
}

/// N-259: `OP_CHECKMULTISIG` as `@bsv/sdk` `Spend` runs it over the compiled
/// layout `0 <sig1..sigN> N <pk1..pkM> M`. The LAST signature is examined
/// against the LAST key first and both lists are walked toward the first. Each
/// examined pair passes the N-197 encoding gates first and a malformed one
/// aborts (a pair never reached is never checked); a signature that verifies
/// consumes its key, a key is consumed either way, and the check fails once
/// fewer keys remain than signatures. N > M aborts, as in `Spend`. NULLFAIL
/// (BIP146, N-198): a failing check with ANY non-empty signature aborts on a
/// node (`Spend` has no NULLFAIL); only an all-empty one yields `false`.
///
/// `sigs_val` and `pks_val` must be `ANFValue.array` whose elements are
/// `ANFValue.bytes` (hex-encoded) — what `stateValueToAnf` produces for a
/// `StateValue.array_value` of `bytes` leaves and what an `array_literal`
/// ANF binding produces from byte-shaped element refs. Any other shape yields
/// `false`. Returns `null` where the script aborts.
fn verifyMultiSigReal(
    allocator: std.mem.Allocator,
    sigs_val: ANFValue,
    pks_val: ANFValue,
    sighash: [32]u8,
) ?bool {
    const sigs = switch (sigs_val) {
        .array => |a| a,
        else => return false,
    };
    const pks = switch (pks_val) {
        .array => |a| a,
        else => return false,
    };
    if (sigs.len > pks.len) return null;
    var nsigs: usize = sigs.len;
    var nkeys: usize = pks.len;
    var success = true;
    while (success and nsigs > 0) {
        const sig = sigs[nsigs - 1];
        const pk = pks[nkeys - 1];
        if (checkSigEncodingError(allocator, sig, pk) != null) return null;
        if (anfNonEmptyBytes(sig) and verifyEcdsaReal(allocator, sig, pk, sighash)) nsigs -= 1;
        nkeys -= 1;
        if (nsigs > nkeys) success = false; // fewer keys left than signatures
    }
    if (!success) {
        for (sigs) |sig| {
            if (anfNonEmptyBytes(sig)) return null;
        }
    }
    return success;
}

fn anfNonEmptyBytes(v: ANFValue) bool {
    return switch (v) {
        .bytes => |b| b.len > 0,
        else => false,
    };
}

/// Verify that hash256(preimage) equals the supplied 32-byte sighash —
/// the on-chain `OP_PUSH_TX` semantic for `checkPreimage`.
fn verifyPreimageReal(
    allocator: std.mem.Allocator,
    pre_val: ANFValue,
    sighash: [32]u8,
) bool {
    const pre_hex = switch (pre_val) {
        .bytes => |b| b,
        else => return false,
    };
    const pre_bytes = bsvz.primitives.hex.decode(allocator, pre_hex) catch return false;
    defer allocator.free(pre_bytes);
    var first: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(pre_bytes, &first, .{});
    var second: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&first, &second, .{});
    return std.mem.eql(u8, &second, &sighash);
}

/// F-0227: where the compiled extractors split a field out of the BIP-143
/// preimage. A negative offset counts from the end. `length` 0 is scriptCode,
/// which runs from byte 104 to 52 bytes before the end. `.unsigned` is a
/// zero-padded OP_BIN2NUM, `.signed` a plain one.
const PreimageField = struct { offset: isize, length: usize, kind: enum { unsigned, signed, bytes } };

fn preimageField(func: []const u8) ?PreimageField {
    const fields = std.StaticStringMap(PreimageField).initComptime(.{
        .{ "extractVersion", PreimageField{ .offset = 0, .length = 4, .kind = .unsigned } },
        .{ "extractHashPrevouts", PreimageField{ .offset = 4, .length = 32, .kind = .bytes } },
        .{ "extractHashSequence", PreimageField{ .offset = 36, .length = 32, .kind = .bytes } },
        .{ "extractOutpoint", PreimageField{ .offset = 68, .length = 36, .kind = .bytes } },
        .{ "extractInputIndex", PreimageField{ .offset = 100, .length = 4, .kind = .signed } },
        .{ "extractScriptCode", PreimageField{ .offset = 104, .length = 0, .kind = .bytes } },
        .{ "extractAmount", PreimageField{ .offset = -52, .length = 8, .kind = .signed } },
        .{ "extractSequence", PreimageField{ .offset = -44, .length = 4, .kind = .unsigned } },
        .{ "extractOutputHash", PreimageField{ .offset = -40, .length = 32, .kind = .bytes } },
        .{ "extractOutputs", PreimageField{ .offset = -40, .length = 32, .kind = .bytes } },
        .{ "extractLocktime", PreimageField{ .offset = -8, .length = 4, .kind = .unsigned } },
        .{ "extractSigHashType", PreimageField{ .offset = -4, .length = 4, .kind = .unsigned } },
    });
    return fields.get(func);
}

/// The field as lower-case hex, or null where the preimage is not hex or is too
/// short for it (the script's OP_SPLIT aborts).
fn splitPreimage(allocator: std.mem.Allocator, field: PreimageField, preimage: ANFValue) error{OutOfMemory}!?[]const u8 {
    if (preimage != .bytes or !script_utils.isHexBytes(preimage.bytes)) return null;
    const hex = preimage.bytes;
    const n: isize = @intCast(hex.len / 2);
    const start = if (field.offset < 0) n + field.offset else field.offset;
    const end = if (field.length == 0) n - 52 else start + @as(isize, @intCast(field.length));
    if (start < 0 or end < start or end > n) return null;
    return try std.ascii.allocLowerString(allocator, hex[@intCast(start * 2)..@intCast(end * 2)]);
}

/// The script in a scriptCode (hex), or null when its CompactSize length is
/// wrong.
fn scriptCodeScript(script_code: []const u8) ?[]const u8 {
    if (script_code.len < 2) return null;
    const size: usize = switch (hexByteDecode(script_code[0], script_code[1])) {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        else => 0,
    };
    if (script_code.len < 2 + size * 2) return null;
    const script = script_code[2 + size * 2 ..];
    var length: u64 = 0;
    if (size == 0) {
        length = hexByteDecode(script_code[0], script_code[1]);
    } else {
        var i = size;
        while (i > 0) : (i -= 1) length = length << 8 | hexByteDecode(script_code[i * 2], script_code[i * 2 + 1]);
    }
    return if (length == script.len / 2) script else null;
}

/// Refuse unless the scriptCode of every SigHashPreimage argument whose hash256 is
/// the sighash is this contract's: the state of the call, and the code the
/// artifact and `constructor_args` give, from where the method checks that
/// argument. Each one gets an entry in `script_bytes`, which follows the value
/// through aliases, branches and helpers; no other ByteString has one. `allocator`
/// is an arena.
fn bindPreimage(
    allocator: std.mem.Allocator,
    ctx: *StrictCtx,
    rc: *const RealCryptoCtx,
    method: *const ANFMethod,
    anf: *const ANFProgram,
    env: *const std.StringHashMap(ANFValue),
    constructor_args: []const ANFValue,
    script_bytes: *std.StringHashMap([]const u8),
) error{ OutOfMemory, ScriptNumberError, AssertionFailure }!void {
    for (method.params) |param| {
        if (!std.mem.eql(u8, param.type_name, "SigHashPreimage")) continue;
        const slot = try paramSlot(allocator, anf, param.name);
        const preimage = env.get(slot) orelse continue;
        if (!verifyPreimageReal(allocator, preimage, rc.sighash)) continue;
        ctx.last_binding_name = param.name;
        const script_code = (try splitPreimage(allocator, preimageField("extractScriptCode").?, preimage)) orelse return error.ScriptNumberError;
        const script = scriptCodeScript(script_code);
        var tail: []const u8 = "";
        for (anf.properties) |p| {
            if (p.readonly) continue;
            ctx.refusal = "the preimage's scriptCode does not carry the state the call runs with";
            const state = (try carriedState(allocator, script, anf, env)) orelse return error.AssertionFailure;
            tail = try std.mem.concat(allocator, u8, &.{ "6a", state });
            break;
        }
        ctx.refusal = "the artifact is needed to compare the preimage's scriptCode with the contract's script";
        const artifact = rc.artifact orelse return error.AssertionFailure;
        ctx.refusal = "the contract's script cannot be built";
        const expected = contractScript(allocator, artifact, constructor_args, script orelse "", method.name, param.name, tail) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                if (err == error.ScriptCodeNotRecorded) ctx.refusal = "the artifact does not record which part of the script the preimage is checked against; compile the contract again with a current compiler";
                return error.AssertionFailure;
            },
        };
        ctx.refusal = "the preimage's scriptCode is not the script of this contract";
        if (script == null or !std.ascii.eqlIgnoreCase(script.?, expected)) return error.AssertionFailure;
        ctx.refusal = "";
        ctx.preimage = preimage.bytes;
        const raw = try allocator.alloc(u8, preimage.bytes.len / 2);
        for (raw, 0..) |*byte, i| byte.* = hexByteDecode(preimage.bytes[i * 2], preimage.bytes[i * 2 + 1]);
        try script_bytes.put(slot, raw);
    }
}

/// The script the preimage of `method_name` must carry: that of the artifact with
/// `constructor_args` and the state in `tail`, from after the OP_CODESEPARATOR
/// the method checks its preimage at. An inscription in `script` is data, not
/// code: it is taken over. `allocator` is an arena.
fn contractScript(
    allocator: std.mem.Allocator,
    artifact: *sdk_types.RunarArtifact,
    constructor_args: []const ANFValue,
    script: []const u8,
    method_name: []const u8,
    preimage_param: []const u8,
    tail: []const u8,
) ![]const u8 {
    const args = try allocator.alloc(sdk_types.StateValue, constructor_args.len);
    for (constructor_args, args) |arg, *out| out.* = scalarStateValue(arg) orelse return error.InvalidConstructorArg;
    var contract = try contract_mod.RunarContract.init(allocator, artifact, args);
    if (try ordinals.parseInscriptionEnvelope(allocator, script)) |inscription| try contract.withInscription(inscription);
    return contract.preimageScript(method_name, preimage_param, tail);
}

/// Why `checkSignatureDigest` and `checkBoundPreimage` refuse.
const other_digest = "a signature covers another digest than the supplied sighash: " ++
    "it is checked at another point of the script than the preimage, or has another sighash type";

/// On chain each check hashes the transaction with the script from the last
/// OP_CODESEPARATOR on, and a signature brings its own sighash type. This mode has
/// one digest: that of the preimage, where the method checks it. Refuse a
/// non-empty signature that has another one, before that check or of another type.
/// Without a preimage the type is unknown and is not checked.
fn checkSignatureDigest(sigs: ANFValue, ctx: *StrictCtx) error{AssertionFailure}!void {
    switch (sigs) {
        .array => |items| for (items) |sig| try checkSignatureDigest(sig, ctx),
        .bytes => |hex| {
            if (hex.len < 2) return;
            ctx.signed = true;
            const pre = ctx.preimage orelse return;
            if (ctx.preimage_checked and hasSighashType(pre, hexByteDecode(hex[hex.len - 2], hex[hex.len - 1]))) return;
            ctx.refusal = other_digest;
            return error.AssertionFailure;
        },
        else => {},
    }
}

/// The last four bytes of a BIP-143 preimage (hex) are its sighash type,
/// little-endian.
fn hasSighashType(preimage: []const u8, sighash_type: u8) bool {
    const at = preimage.len - 8;
    return hexByteDecode(preimage[at], preimage[at + 1]) == sighash_type and std.mem.eql(u8, preimage[at + 2 ..], "000000");
}

/// `checkPreimage` on chain: false when the hash differs, or the sighash type is
/// not the one the script appends to its signature. `bound`: the operand is an
/// argument that `bindPreimage` compared with the contract's script. Equal bytes
/// from elsewhere are not enough: this check may cover another part of it.
fn checkBoundPreimage(allocator: std.mem.Allocator, ctx: *StrictCtx, preimage: ANFValue, bound: bool, node: CheckPreimage) error{AssertionFailure}!ANFValue {
    if (ctx.signed) {
        ctx.refusal = other_digest;
        return error.AssertionFailure;
    }
    if (!verifyPreimageReal(allocator, preimage, ctx.real_crypto.?.sighash)) return .{ .boolean = false };
    if (!bound) {
        ctx.refusal = "the preimage is not a SigHashPreimage argument of the method, so its scriptCode was not checked";
        return error.AssertionFailure;
    }
    if (!hasSighashType(preimage.bytes, node.sighash_flag)) return .{ .boolean = false };
    var version: [4]u8 = undefined;
    for (&version, 0..) |*byte, i| byte.* = hexByteDecode(preimage.bytes[i * 2], preimage.bytes[i * 2 + 1]);
    if (node.binding_variant_all and std.mem.readInt(i32, &version, .little) <= 1) {
        ctx.refusal = "the method has @bindingVariant all, so it needs a transaction with nVersion greater than 1";
        return error.AssertionFailure;
    }
    ctx.preimage_checked = true;
    return .{ .boolean = true };
}

fn scalarStateValue(v: ANFValue) ?sdk_types.StateValue {
    return switch (v) {
        .int => |n| .{ .int = n },
        .wide => |w| .{ .big_int = w },
        .boolean => |b| .{ .boolean = b },
        .bytes => |b| .{ .bytes = b },
        .array, .none => null,
    };
}

/// The state section of the script, after its last OP_RETURN, or null unless it is
/// the serialization of the mutable properties the interpreter runs with. The whole
/// section is compared: with a variable-length field, another state's bytes can
/// end with the caller's.
fn carriedState(
    allocator: std.mem.Allocator,
    script: ?[]const u8,
    anf: *const ANFProgram,
    env: *const std.StringHashMap(ANFValue),
) error{OutOfMemory}!?[]const u8 {
    const at = state_mod.findLastOpReturn(script orelse return null) orelse return null;
    const section = script.?[at + 2 ..];
    var fields: std.ArrayList(sdk_types.StateField) = .empty;
    var values: std.ArrayList(sdk_types.StateValue) = .empty;
    for (anf.properties) |p| {
        if (p.readonly) continue;
        try fields.append(allocator, .{ .name = p.name, .type_name = p.type_name, .index = @intCast(fields.items.len) });
        try values.append(allocator, scalarStateValue(env.get(p.name) orelse anf_none) orelse return null);
    }
    const state = state_mod.serializeState(allocator, fields.items, values.items) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    return if (std.ascii.eqlIgnoreCase(section, state)) state else null;
}

// ---------------------------------------------------------------------------
// Numeric/truthiness helpers
// ---------------------------------------------------------------------------

fn getArg(arg_names: []const []const u8, idx: usize, env: *const std.StringHashMap(ANFValue)) ANFValue {
    if (idx >= arg_names.len) return anf_none;
    return env.get(arg_names[idx]) orelse anf_none;
}

/// F-0161 (N1): set by `toInt` when a ByteString that is not a decimal number
/// is read as a number. `toInt` has many callers and no error channel, so it
/// records the refusal here; evalBindings returns error.NotModelled after the
/// binding that read it. Cleared at the start of every runMethod and whenever
/// it is reported.
threadlocal var non_numeric_read: bool = false;

/// `-?[0-9]+n?` within i64, else null.
fn parseDecimalBytes(b: []const u8) ?i64 {
    const t = if (b.len > 0 and b[b.len - 1] == 'n') b[0 .. b.len - 1] else b;
    const digits = if (t.len > 0 and t[0] == '-') t[1..] else t;
    if (digits.len == 0) return null;
    for (digits) |c| if (c < '0' or c > '9') return null;
    return std.fmt.parseInt(i64, t, 10) catch null;
}

/// `toInt` without recording a non-numeric read (F-0161 N1), for speculative
/// reads whose value is only used if the builtin turns out to be numeric.
fn toIntQuiet(v: ANFValue) i64 {
    const saved = non_numeric_read;
    defer non_numeric_read = saved;
    return toInt(v);
}

fn toInt(v: ANFValue) i64 {
    return switch (v) {
        .int => |n| n,
        .boolean => |b| if (b) @as(i64, 1) else @as(i64, 0),
        .bytes => |b| {
            // F-0161 (N1): a ByteString read as a number. A digit-only string
            // (optionally `n`-suffixed, as JSON bigints are) is read as decimal,
            // as the TS and Ruby interpreters read it; anything else used to
            // become 0, a value the script never computes. It is flagged here
            // and refused by evalBindings (error.NotModelled).
            return parseDecimalBytes(b) orelse {
                non_numeric_read = true;
                return 0;
            };
        },
        // Arrays and none have no numeric coercion — fall through to 0 to
        // mirror how `asHex` returns "" and the rest of the lenient
        // interpreter degrades gracefully on type mismatches.
        .array => 0,
        // Unreached: every numeric consumer refuses a `.wide` first (N-163).
        .wide => 0,
        .none => 0,
    };
}

/// N-163: a `.wide` value, or an array holding one.
fn isWide(v: ANFValue) bool {
    return switch (v) {
        .wide => true,
        .array => |items| for (items) |it| {
            if (isWide(it)) break true;
        } else false,
        else => false,
    };
}

fn isTruthy(v: ANFValue) bool {
    return switch (v) {
        .boolean => |b| b,
        .int => |n| n != 0,
        .bytes => |b| b.len > 0 and !std.mem.eql(u8, b, "0") and !std.mem.eql(u8, b, "false"),
        // A non-empty array is truthy; an empty array is falsy. Matches the
        // TS / Java reference shapes (empty `[]` is falsy in lenient mode).
        .array => |a| a.len > 0,
        // Outside i64, so never zero.
        .wide => true,
        .none => false,
    };
}

fn asHex(v: ANFValue) []const u8 {
    return switch (v) {
        .bytes => |b| b,
        else => "",
    };
}

// ---------------------------------------------------------------------------
// Byte encoding helpers
// ---------------------------------------------------------------------------

/// `num2bin(n, byte_len)` — exactly what OP_NUM2BIN computes (NEW-013).
///
/// The order of the two steps below is load-bearing. This used to set the sign
/// bit on the last MAGNITUDE byte and pad zeros AFTER it, so `num2bin(-1, 2)`
/// produced `8100` while the script produces `0180`. The result is the bytes
/// the SDK puts in the call transaction, so the wrong order built continuations
/// the deployed script rejects — and six of the seven SDKs shared the mistake,
/// which is why tier-vs-tier parity never caught it.
///
/// The engine pads FIRST and then puts the sign bit on the new most-significant
/// byte.
fn num2binHex(allocator: std.mem.Allocator, n: i64, byte_len: usize) ANFValue {
    if (byte_len == 0) return .{ .bytes = "" };

    // 1. Minimal BSV script-number encoding: little-endian magnitude with the
    //    sign in bit 7 of the top byte, growing one byte when magnitude data
    //    already occupies that bit.
    const negative = n < 0;
    var abs_val: u64 = @abs(n);

    var bytes_buf: [17]u8 = undefined;
    var num_bytes: usize = 0;
    while (abs_val > 0 and num_bytes < bytes_buf.len) : (num_bytes += 1) {
        bytes_buf[num_bytes] = @intCast(abs_val & 0xff);
        abs_val >>= 8;
    }
    if (num_bytes > 0) {
        if ((bytes_buf[num_bytes - 1] & 0x80) != 0) {
            if (num_bytes < bytes_buf.len) {
                bytes_buf[num_bytes] = if (negative) 0x80 else 0x00;
                num_bytes += 1;
            }
        } else if (negative) {
            bytes_buf[num_bytes - 1] |= 0x80;
        }
    }

    // 2b. Padded: lift the sign bit off the magnitude so it can be re-applied
    //     to the byte that is now most significant. 2a (field narrower than the
    //     value, which OP_NUM2BIN rejects outright as an impossible encoding)
    //     keeps the historical truncation: the encoding is used as-is.
    var sign_bit: u8 = 0;
    if (num_bytes > 0 and num_bytes < byte_len) {
        sign_bit = bytes_buf[num_bytes - 1] & 0x80;
        bytes_buf[num_bytes - 1] &= 0x7f;
    }

    const result = allocator.alloc(u8, byte_len * 2) catch return .{ .bytes = "" };
    @memset(result, '0');

    // Write LE bytes as hex; everything past `write_len` stays zero-padded.
    const hex_chars = "0123456789abcdef";
    const write_len = @min(num_bytes, byte_len);
    for (0..write_len) |i| {
        const b = bytes_buf[i];
        result[i * 2] = hex_chars[b >> 4];
        result[i * 2 + 1] = hex_chars[b & 0x0f];
    }

    // The sign lands on the new most-significant byte, which is pure padding
    // here (`num_bytes < byte_len` guarded above), so it is exactly 0x80.
    if (sign_bit != 0) {
        result[(byte_len - 1) * 2] = '8';
        result[(byte_len - 1) * 2 + 1] = '0';
    }

    return .{ .bytes = result };
}

fn gcdU64(x: i64, y: i64) u64 {
    var a: u64 = @abs(x);
    var b: u64 = @abs(y);
    while (b != 0) {
        const t = b;
        b = a % b;
        a = t;
    }
    return a;
}

/// OP_BIN2NUM: sign-magnitude little-endian, the sign is bit 7 of the LAST
/// byte (a trailing 0x00 is sign padding meaning "non-negative"). D12 BM-F1:
/// this used to strip trailing zero bytes first and read the sign off the
/// previous byte (`ff00` -> -127, script 255), and wrapped past 8 bytes.
/// Returns null when the value is outside i64.
fn bin2numInt(hex: []const u8) ?i64 {
    const num_bytes = hex.len / 2;
    if (num_bytes == 0) return 0;
    const negative = (hexByteDecode(hex[(num_bytes - 1) * 2], hex[(num_bytes - 1) * 2 + 1]) & 0x80) != 0;
    // Magnitude: every byte, sign bit cleared on the last one.
    var mag: u128 = 0;
    var i: usize = num_bytes;
    while (i > 0) {
        i -= 1;
        var b = hexByteDecode(hex[i * 2], hex[i * 2 + 1]);
        if (i == num_bytes - 1) b &= 0x7f;
        if (mag > (std.math.maxInt(u128) >> 8)) return null;
        mag = (mag << 8) | b;
    }
    if (negative) {
        if (mag > @as(u128, 1) << 63) return null;
        return @intCast(-@as(i128, @intCast(mag)));
    }
    if (mag > std.math.maxInt(i64)) return null;
    return @intCast(mag);
}

fn hexByteDecode(hi: u8, lo: u8) u8 {
    return (hexNibble(hi) << 4) | hexNibble(lo);
}

fn hexNibble(c: u8) u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return 0;
}

// ---------------------------------------------------------------------------
// Modular exponentiation (for Baby Bear field inverse)
// ---------------------------------------------------------------------------

fn modPow(base_val: i64, exp_val: i64, modulus: i64) i64 {
    if (modulus == 1) return 0;
    var result: i128 = 1;
    var b: i128 = @rem(@as(i128, base_val), @as(i128, modulus));
    if (b < 0) b += modulus;
    var e: i128 = exp_val;
    const m: i128 = modulus;
    while (e > 0) {
        if (@rem(e, 2) == 1) {
            result = @rem(result * b, m);
        }
        e = @divTrunc(e, 2);
        b = @rem(b * b, m);
    }
    return @intCast(result);
}

// ---------------------------------------------------------------------------
// Merkle root computation
// ---------------------------------------------------------------------------

/// Port of the TS reference's merkleRootSha256(leaf, proof, index, depth):
/// fold `depth` 32-byte siblings from `proof`, bit i of `index` choosing which
/// side the sibling goes on. F-0161: this used to return 32 zero bytes.
fn computeMerkleRootSha256(allocator: std.mem.Allocator, arg_names: []const []const u8, env: *const std.StringHashMap(ANFValue)) ANFValue {
    var current: []const u8 = switch (getArg(arg_names, 0, env)) {
        .bytes => |b| b,
        else => "",
    };
    const proof: []const u8 = switch (getArg(arg_names, 1, env)) {
        .bytes => |b| b,
        else => "",
    };
    const index = toInt(getArg(arg_names, 2, env));
    const depth = toInt(getArg(arg_names, 3, env));
    var i: i64 = 0;
    while (i < depth) : (i += 1) {
        const iu: usize = @intCast(i);
        const start = @min(iu * 64, proof.len);
        const end = @min((iu + 1) * 64, proof.len);
        const sibling = proof[start..end];
        const bit: i64 = if (i < 64) (index >> @intCast(i)) & 1 else (if (index < 0) 1 else 0);
        const preimage = (if (bit == 1)
            std.mem.concat(allocator, u8, &[_][]const u8{ sibling, current })
        else
            std.mem.concat(allocator, u8, &[_][]const u8{ current, sibling })) catch return .{ .bytes = "" };
        current = switch (hashFn(allocator, "sha256", .{ .bytes = preimage })) {
            .bytes => |b| b,
            else => "",
        };
    }
    return .{ .bytes = current };
}

// ---------------------------------------------------------------------------
// JSON parsing for ANF IR
// ---------------------------------------------------------------------------

/// Parse an ANFProgram from JSON text. The parsed ANF shares lifetime with
/// the returned program; caller must keep the allocator alive.
pub fn parseANFFromJson(allocator: std.mem.Allocator, json_text: []const u8) !ANFProgram {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_text, .{});
    defer parsed.deinit();

    return parseANFFromJsonValue(allocator, parsed.value);
}

/// Errors the ANF JSON reader returns. InvalidANFNumber: a JSON number the
/// interpreter cannot hold as an i64 (R3-ZIG-ANF-FLOAT) -- a float outside
/// i64, a fraction, a number std.json could only keep as text (an integer
/// past i64, 1e400), or a negative loop count.
pub const ANFParseError = error{ OutOfMemory, InvalidANFNumber };

fn parseANFFromJsonValue(allocator: std.mem.Allocator, root_val: std.json.Value) ANFParseError!ANFProgram {
    if (root_val != .object) return ANFProgram{};
    const root = root_val.object;

    var program = ANFProgram{};

    if (root.get("contractName")) |v| {
        if (v == .string) program.contract_name = try allocator.dupe(u8, v.string);
    }

    // Parse properties
    if (root.get("properties")) |props_val| {
        if (props_val == .array) {
            const items = props_val.array.items;
            var props = try allocator.alloc(ANFProperty, items.len);
            for (items, 0..) |item, i| {
                props[i] = try parseANFProperty(allocator, item);
            }
            program.properties = props;
        }
    }

    // Parse methods
    if (root.get("methods")) |methods_val| {
        if (methods_val == .array) {
            const items = methods_val.array.items;
            var methods = try allocator.alloc(ANFMethod, items.len);
            for (items, 0..) |item, i| {
                methods[i] = try parseANFMethod(allocator, item);
            }
            program.methods = methods;
        }
    }

    return program;
}

fn parseANFProperty(allocator: std.mem.Allocator, val: std.json.Value) ANFParseError!ANFProperty {
    if (val != .object) return ANFProperty{};
    const obj = val.object;
    var prop = ANFProperty{};
    if (obj.get("name")) |v| {
        if (v == .string) prop.name = try allocator.dupe(u8, v.string);
    }
    if (obj.get("type")) |v| {
        if (v == .string) prop.type_name = try allocator.dupe(u8, v.string);
    }
    if (obj.get("readonly")) |v| {
        if (v == .bool) prop.readonly = v.bool;
    }
    if (obj.get("initialValue")) |v| {
        prop.initial_value = try parseJSONToANFValue(allocator, v);
    }
    return prop;
}

fn parseANFMethod(allocator: std.mem.Allocator, val: std.json.Value) ANFParseError!ANFMethod {
    if (val != .object) return ANFMethod{};
    const obj = val.object;
    var meth = ANFMethod{};
    if (obj.get("name")) |v| {
        if (v == .string) meth.name = try allocator.dupe(u8, v.string);
    }
    if (obj.get("isPublic")) |v| {
        if (v == .bool) meth.is_public = v.bool;
    }
    if (obj.get("params")) |params_val| {
        if (params_val == .array) {
            const items = params_val.array.items;
            var params = try allocator.alloc(ANFParam, items.len);
            for (items, 0..) |item, i| {
                params[i] = try parseANFParam(allocator, item);
            }
            meth.params = params;
        }
    }
    if (obj.get("body")) |body_val| {
        if (body_val == .array) {
            const items = body_val.array.items;
            var body = try allocator.alloc(ANFBinding, items.len);
            for (items, 0..) |item, i| {
                body[i] = try parseANFBinding(allocator, item);
            }
            meth.body = body;
        }
    }
    return meth;
}

fn parseANFParam(allocator: std.mem.Allocator, val: std.json.Value) error{OutOfMemory}!ANFParam {
    if (val != .object) return ANFParam{};
    const obj = val.object;
    var param = ANFParam{};
    if (obj.get("name")) |v| {
        if (v == .string) param.name = try allocator.dupe(u8, v.string);
    }
    if (obj.get("type")) |v| {
        if (v == .string) param.type_name = try allocator.dupe(u8, v.string);
    }
    return param;
}

fn parseANFBinding(allocator: std.mem.Allocator, val: std.json.Value) ANFParseError!ANFBinding {
    if (val != .object) return ANFBinding{};
    const obj = val.object;
    var binding = ANFBinding{};
    if (obj.get("name")) |v| {
        if (v == .string) binding.name = try allocator.dupe(u8, v.string);
    }
    if (obj.get("value")) |v| {
        binding.value = try parseANFNode(allocator, v);
    }
    return binding;
}

fn parseANFNode(allocator: std.mem.Allocator, val: std.json.Value) ANFParseError!ANFNode {
    if (val != .object) return .{ .unknown = {} };
    const obj = val.object;

    const kind = if (obj.get("kind")) |v| (if (v == .string) v.string else "") else "";

    if (std.mem.eql(u8, kind, "load_param")) {
        const name = if (obj.get("name")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        return .{ .load_param = .{ .name = name } };
    }
    if (std.mem.eql(u8, kind, "load_prop")) {
        const name = if (obj.get("name")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        return .{ .load_prop = .{ .name = name } };
    }
    if (std.mem.eql(u8, kind, "load_const")) {
        const value_node = obj.get("value") orelse return .{ .load_const = .{} };
        return .{ .load_const = .{ .value = try parseJSONToANFValue(allocator, value_node) } };
    }
    if (std.mem.eql(u8, kind, "bin_op")) {
        return .{ .bin_op = .{
            .op = if (obj.get("op")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .left = if (obj.get("left")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .right = if (obj.get("right")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .result_type = if (obj.get("result_type")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else if (obj.get("resultType")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
        } };
    }
    if (std.mem.eql(u8, kind, "unary_op")) {
        return .{ .unary_op = .{
            .op = if (obj.get("op")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .operand = if (obj.get("operand")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .result_type = if (obj.get("result_type")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else if (obj.get("resultType")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
        } };
    }
    if (std.mem.eql(u8, kind, "call")) {
        const func_name = if (obj.get("func")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        var call_args: std.ArrayListUnmanaged([]const u8) = .empty;
        if (obj.get("args")) |a| {
            if (a == .array) {
                for (a.array.items) |item| {
                    if (item == .string) {
                        try call_args.append(allocator, try allocator.dupe(u8, item.string));
                    }
                }
            }
        }
        return .{ .call = .{ .func = func_name, .args = try call_args.toOwnedSlice(allocator) } };
    }
    if (std.mem.eql(u8, kind, "method_call")) {
        const mname = if (obj.get("method")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        var call_args: std.ArrayListUnmanaged([]const u8) = .empty;
        if (obj.get("args")) |a| {
            if (a == .array) {
                for (a.array.items) |item| {
                    if (item == .string) {
                        try call_args.append(allocator, try allocator.dupe(u8, item.string));
                    }
                }
            }
        }
        return .{ .method_call = .{ .method = mname, .args = try call_args.toOwnedSlice(allocator) } };
    }
    if (std.mem.eql(u8, kind, "update_prop")) {
        return .{ .update_prop = .{
            .name = if (obj.get("name")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .value = if (obj.get("value")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
        } };
    }
    if (std.mem.eql(u8, kind, "assert")) {
        const value_ref = if (obj.get("value")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        const marker = if (obj.get("isAutoInjectedStateCheck")) |v| (v == .bool and v.bool) else false;
        return .{ .assert_node = .{ .value = value_ref, .is_auto_injected_state_check = marker } };
    }
    if (std.mem.eql(u8, kind, "check_preimage") or std.mem.eql(u8, kind, "deserialize_state")) {
        const preimage = if (obj.get("preimage")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        if (kind[0] == 'c') return .{ .check_preimage = .{
            .preimage = preimage,
            .sighash_flag = if (obj.get("sighashFlag")) |v| (if (v == .integer) std.math.cast(u8, v.integer) orelse 0 else 0) else 0x41,
            .binding_variant_all = if (obj.get("bindingVariant")) |v| v == .string and std.mem.eql(u8, v.string, "all") else false,
        } };
        return .{ .deserialize_state = .{ .preimage = preimage } };
    }
    if (std.mem.eql(u8, kind, "get_state_script")) return .{ .get_state_script = .{} };
    if (std.mem.eql(u8, kind, "add_raw_output")) {
        return .{ .add_raw_output = .{
            .satoshis = if (obj.get("satoshis")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .script_bytes = if (obj.get("scriptBytes")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
        } };
    }
    if (std.mem.eql(u8, kind, "add_data_output")) {
        return .{ .add_data_output = .{
            .satoshis = if (obj.get("satoshis")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
            .script_bytes = if (obj.get("scriptBytes")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "",
        } };
    }
    if (std.mem.eql(u8, kind, "add_output")) {
        var state_values: std.ArrayListUnmanaged([]const u8) = .empty;
        if (obj.get("stateValues")) |sv| {
            if (sv == .array) {
                for (sv.array.items) |item| {
                    if (item == .string) {
                        try state_values.append(allocator, try allocator.dupe(u8, item.string));
                    }
                }
            }
        }
        const satoshis = if (obj.get("satoshis")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        return .{ .add_output = .{ .satoshis = satoshis, .state_values = try state_values.toOwnedSlice(allocator) } };
    }
    if (std.mem.eql(u8, kind, "array_literal")) {
        var elements: std.ArrayListUnmanaged([]const u8) = .empty;
        if (obj.get("elements")) |e| {
            if (e == .array) {
                for (e.array.items) |item| {
                    if (item == .string) {
                        try elements.append(allocator, try allocator.dupe(u8, item.string));
                    }
                }
            }
        }
        return .{ .array_literal = .{ .elements = try elements.toOwnedSlice(allocator) } };
    }
    if (std.mem.eql(u8, kind, "if")) {
        const cond = if (obj.get("cond")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        var then_branch: std.ArrayListUnmanaged(ANFBinding) = .empty;
        if (obj.get("then")) |t| {
            if (t == .array) {
                for (t.array.items) |item| {
                    try then_branch.append(allocator, try parseANFBinding(allocator, item));
                }
            }
        }
        var else_branch: std.ArrayListUnmanaged(ANFBinding) = .empty;
        if (obj.get("else")) |e| {
            if (e == .array) {
                for (e.array.items) |item| {
                    try else_branch.append(allocator, try parseANFBinding(allocator, item));
                }
            }
        }
        return .{ .if_node = .{
            .cond = cond,
            .then_branch = try then_branch.toOwnedSlice(allocator),
            .else_branch = try else_branch.toOwnedSlice(allocator),
        } };
    }
    if (std.mem.eql(u8, kind, "loop")) {
        // A negative count reached @intCast unchecked: a panic on artifact
        // JSON, the same defect class as the float arm below.
        const count: usize = if (obj.get("count")) |v| (if (v == .integer) (std.math.cast(usize, v.integer) orelse return error.InvalidANFNumber) else 0) else 0;
        const iter_var = if (obj.get("iterVar")) |v| (if (v == .string) try allocator.dupe(u8, v.string) else "") else "";
        // Issue #121: iterator start value (bare number or decimal `Nn` string)
        // and step direction. Absent fields default to a zero-start counting-up
        // loop.
        const start: i64 = if (obj.get("start")) |v| switch (v) {
            .integer => |i| i,
            .string => |s| blk: {
                const text = if (s.len > 0 and s[s.len - 1] == 'n') s[0 .. s.len - 1] else s;
                break :blk std.fmt.parseInt(i64, text, 10) catch 0;
            },
            else => 0,
        } else 0;
        const step: i64 = if (obj.get("step")) |v| (if (v == .integer and v.integer < 0) @as(i64, -1) else 1) else 1;
        var body: std.ArrayListUnmanaged(ANFBinding) = .empty;
        if (obj.get("body")) |b| {
            if (b == .array) {
                for (b.array.items) |item| {
                    try body.append(allocator, try parseANFBinding(allocator, item));
                }
            }
        }
        return .{ .loop_node = .{
            .count = count,
            .iter_var = iter_var,
            .body = try body.toOwnedSlice(allocator),
            .start = start,
            .step = step,
        } };
    }
    // F-0161: parsed so evalNode can apply the TS out_arity==0 carve-out; it
    // used to fall through to `.unknown` (evaluated as none).
    if (std.mem.eql(u8, kind, "raw_script")) {
        const out_arity: ?i64 = if (obj.get("out_arity")) |v| (if (v == .integer) v.integer else null) else null;
        return .{ .raw_script = .{ .out_arity = out_arity } };
    }
    // Any other kind (including "nop", which no compiler emits) is `.unknown`,
    // which evalNode refuses (F-0161).
    return .{ .unknown = {} };
}

fn parseJSONToANFValue(allocator: std.mem.Allocator, val: std.json.Value) ANFParseError!ANFValue {
    return switch (val) {
        .integer => |n| .{ .int = n },
        .bool => |b| .{ .boolean = b },
        .string => |s| blk: {
            // Handle BigInt strings like "42n"
            if (s.len > 0 and s[s.len - 1] == 'n') {
                const digits = s[0 .. s.len - 1];
                if (std.fmt.parseInt(i64, digits, 10)) |n| {
                    break :blk .{ .int = n };
                } else |_| {
                    // N-282: outside i64 -> `.wide` (same value N-163 gives a
                    // caller-supplied `StateValue.big_int`), never 0. Dupe —
                    // the source std.json.Parsed is deinit'd by the caller.
                    break :blk .{ .wide = try allocator.dupe(u8, digits) };
                }
            }
            // cifix7: any other JSON string is a ByteString literal. The
            // compiler emits integers as JSON numbers or "<digits>n", and
            // ByteString hex as JSON strings, so a digit-only string such as
            // "0000" is hex bytes. A plain-numeric `parseInt` fallback here
            // read it as int 0 (whose stack bytes are empty), which handed
            // `verifyRabinSig` the wrong message and padding. Rust removed
            // the same fallback; Go keeps the string. A digit-only ByteString
            // read as a NUMBER is still decimal (`toInt`, F-0161 N1).
            // Dupe the string — the source std.json.Parsed is deinit'd by the
            // caller, so we can't hold a slice into its arena.
            break :blk .{ .bytes = try allocator.dupe(u8, s) };
        },
        // R3-ZIG-ANF-FLOAT: @intFromFloat on a float outside i64 or a
        // non-finite one panics (UB in ReleaseFast). Only an integral float
        // inside i64 is a value this interpreter can hold; anything else is an
        // error, and a fraction is refused rather than silently truncated.
        // -2^63 is exact in f64; 2^63 is the first value past i64.
        .float => |f| blk: {
            if (!std.math.isFinite(f) or @trunc(f) != f or
                f < -9223372036854775808.0 or f >= 9223372036854775808.0)
            {
                return error.InvalidANFNumber;
            }
            break :blk .{ .int = @intFromFloat(f) };
        },
        // std.json hands back a number it cannot hold as an i64 or a finite
        // f64 (an integer past i64, 1e400) as its text. That used to fall to
        // `.none` below -- the value silently vanished. An integer outside
        // i64 travels as a "<digits>n" string (the `.wide` arm above).
        .number_string => return error.InvalidANFNumber,
        else => .{ .none = {} },
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// R3-ZIG-ANF-FLOAT: a JSON number that std.json reads as a float (an exponent
// or a fraction) reached `@intFromFloat` unchecked, which PANICS (UB in
// ReleaseFast) for anything outside i64 or non-finite, on artifact JSON. It
// must come back as an error instead. A fraction is refused too rather than
// silently truncated; an integral float inside i64 still loads as that integer.
test "parseANFFromJson refuses an out-of-range or fractional float instead of panicking" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bad = [_][]const u8{
        "{\"properties\":[{\"name\":\"x\",\"type\":\"bigint\",\"initialValue\":1e20}]}",
        "{\"properties\":[{\"name\":\"x\",\"type\":\"bigint\",\"initialValue\":-1e20}]}",
        "{\"properties\":[{\"name\":\"x\",\"type\":\"bigint\",\"initialValue\":1e400}]}",
        "{\"properties\":[{\"name\":\"x\",\"type\":\"bigint\",\"initialValue\":18446744073709551617}]}",
        "{\"properties\":[{\"name\":\"x\",\"type\":\"bigint\",\"initialValue\":1.5}]}",
        "{\"methods\":[{\"name\":\"m\",\"body\":[{\"name\":\"t0\",\"value\":{\"kind\":\"load_const\",\"value\":9.3e18}}]}]}",
        "{\"methods\":[{\"name\":\"m\",\"body\":[{\"name\":\"t0\",\"value\":{\"kind\":\"loop\",\"count\":-1,\"body\":[]}}]}]}",
    };
    for (bad) |text| {
        try std.testing.expectError(error.InvalidANFNumber, parseANFFromJson(a, text));
    }
    // Controls: an integral float inside i64 and a plain integer still load.
    const ok = try parseANFFromJson(a, "{\"properties\":[{\"name\":\"x\",\"type\":\"bigint\",\"initialValue\":1e3},{\"name\":\"y\",\"type\":\"bigint\",\"initialValue\":-42}]}");
    try std.testing.expectEqual(@as(i64, 1000), ok.properties[0].initial_value.?.int);
    try std.testing.expectEqual(@as(i64, -42), ok.properties[1].initial_value.?.int);
}

test "computeNewState with simple increment" {
    const allocator = std.testing.allocator;

    // Build a simple Counter.increment() ANF:
    // load_prop count -> t0
    // load_const 1 -> t1
    // bin_op + t0 t1 -> t2
    // update_prop count t2

    var props = [_]ANFProperty{
        .{ .name = "count", .type_name = "int", .readonly = false },
    };
    var bindings = [_]ANFBinding{
        .{ .name = "t0", .value = .{ .load_prop = .{ .name = "count" } } },
        .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
        .{ .name = "t2", .value = .{ .bin_op = .{ .op = "+", .left = "t0", .right = "t1", .result_type = "int" } } },
        .{ .name = "t3", .value = .{ .update_prop = .{ .name = "count", .value = "t2" } } },
    };
    var methods = [_]ANFMethod{
        .{ .name = "increment", .params = &.{}, .body = &bindings, .is_public = true },
    };
    const anf = ANFProgram{
        .contract_name = "Counter",
        .properties = &props,
        .methods = &methods,
    };

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("count", .{ .int = 5 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();

    var new_state = try computeNewState(allocator, &anf, "increment", current_state, args, &.{});
    defer new_state.deinit();

    const count = new_state.get("count").?;
    try std.testing.expectEqual(@as(i64, 6), count.int);
}

test "computeNewState with update_prop inside an if" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const anf = try parseANFFromJson(a,
        \\{"contractName":"Test","properties":[{"name":"value","type":"bigint","readonly":false}],"methods":[
        \\{"name":"set","isPublic":true,"params":[{"name":"c","type":"boolean"}],"body":[
        \\{"name":"t0","value":{"kind":"load_param","name":"c"}},
        \\{"name":"t1","value":{"kind":"if","cond":"t0",
        \\ "then":[{"name":"t2","value":{"kind":"load_const","value":"42n"}},{"name":"t3","value":{"kind":"update_prop","name":"value","value":"t2"}}],
        \\ "else":[{"name":"t4","value":{"kind":"load_const","value":"7n"}},{"name":"t5","value":{"kind":"update_prop","name":"value","value":"t4"}}]}}]}]}
    );
    for ([_]bool{ true, false }, [_]i64{ 42, 7 }) |c, want| {
        var current_state = std.StringHashMap(ANFValue).init(a);
        try current_state.put("value", .{ .int = 0 });
        var args = std.StringHashMap(ANFValue).init(a);
        try args.put("c", .{ .boolean = c });
        // Not the arena: a leak in computeNewState must fail the test.
        var new_state = try computeNewState(std.testing.allocator, &anf, "set", current_state, args, &.{});
        defer new_state.deinit();
        try std.testing.expectEqual(want, new_state.get("value").?.int);
    }
}

test "computeNewState returns error for unknown method" {
    const allocator = std.testing.allocator;

    const anf = ANFProgram{
        .contract_name = "Test",
        .properties = &.{},
        .methods = &.{},
    };

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();

    const result = computeNewState(allocator, &anf, "nonexistent", current_state, args, &.{});
    try std.testing.expectError(InterpreterError.MethodNotFound, result);
}

test "evalBinOp bytes concatenation" {
    const allocator = std.testing.allocator;
    const result = try evalBinOp(allocator, "+", .{ .bytes = "aabb" }, .{ .bytes = "ccdd" }, "bytes");
    switch (result) {
        .bytes => |b| {
            try std.testing.expectEqualStrings("aabbccdd", b);
            allocator.free(b);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "bigint bitwise/shift use script-number byte semantics (truth table)" {
    const H = struct {
        // Evaluate a bigint binary op through the interpreter, returning the
        // i64 result (or propagating the on-chain ABORT as error).
        fn bin(op: []const u8, a: i64, b: i64) !i64 {
            const r = try evalBinOp(std.testing.allocator, op, .{ .int = a }, .{ .int = b }, "int");
            return switch (r) {
                .int => |v| v,
                else => error.TestUnexpectedResult,
            };
        }
        fn un(op: []const u8, a: i64) !i64 {
            const r = evalUnaryOp(std.testing.allocator, op, .{ .int = a }, "int");
            return switch (r) {
                .int => |v| v,
                else => error.TestUnexpectedResult,
            };
        }
    };

    // Shifts operate on the minimal script-number BYTES, not the numeric value.
    try std.testing.expectEqual(@as(i64, 254), try H.bin("<<", 255, 1)); // NOT 510
    try std.testing.expectEqual(@as(i64, 512), try H.bin("<<", 256, 1));
    try std.testing.expectEqual(@as(i64, 40), try H.bin("<<", 5, 3));
    try std.testing.expectEqual(@as(i64, 4), try H.bin(">>", 32, 3));
    try std.testing.expectEqual(@as(i64, -127), try H.bin(">>", 255, 1));

    // Bitwise NOT flips the operand's script-number bytes.
    try std.testing.expectEqual(@as(i64, -122), try H.un("~", 5)); // NOT -6
    try std.testing.expectEqual(@as(i64, -32512), try H.un("~", 255));
    try std.testing.expectEqual(@as(i64, 0), try H.un("~", 0)); // encode(0) is empty
    // F-1630: the `0` row passes for an operator that does nothing. These do
    // not: 300 is 2c 01, inverted d3 fe; -5 is 85, inverted 7a.
    try std.testing.expectEqual(@as(i64, -32467), try H.un("~", 300));
    try std.testing.expectEqual(@as(i64, 122), try H.un("~", -5));

    // AND/OR/XOR require equal-length operands.
    try std.testing.expectEqual(@as(i64, 1), try H.bin("&", 5, 3));
    try std.testing.expectEqual(@as(i64, 1), try H.bin("&", -1, 5)); // NOT 5

    // Length mismatch / negative shift ABORT, exactly like the opcodes.
    try std.testing.expectError(error.ScriptNumberError, H.bin("&", 255, 1));
    try std.testing.expectError(error.ScriptNumberError, H.bin("|", 7, 0));
    try std.testing.expectError(error.ScriptNumberError, H.bin("<<", 5, -1));
}

test "chained bigint byte-ops thread raw stack bytes through the interpreter" {
    // A shift/bitwise RESULT is a fixed-length, possibly NON-minimal byte array
    // on-chain (`2 << 8` leaves a 1-byte `0x00`; minimal encoding of 0 is
    // empty). Feeding that result to a length-sensitive `& | ^`/shift/`~` must
    // see the REAL length, or the interpreter diverges from the deployed script
    // — a funds-relevant bug. These run through the full interpreter (evalNode +
    // the byte-op side map), unlike the single-op truth-table test above which
    // pins evalBinOp/evalUnaryOp directly.
    const allocator = std.testing.allocator;

    const H = struct {
        // Run a single public method whose body stores the chained result into
        // the mutable `result` property; return `result` (or propagate the
        // on-chain ScriptNumberError abort).
        fn run(a: std.mem.Allocator, body: []ANFBinding) !i64 {
            var props = [_]ANFProperty{
                .{ .name = "result", .type_name = "int", .readonly = false },
            };
            var methods = [_]ANFMethod{
                .{ .name = "run", .params = &.{}, .body = body, .is_public = true },
            };
            const anf = ANFProgram{
                .contract_name = "Chain",
                .properties = &props,
                .methods = &methods,
            };
            var cs = std.StringHashMap(ANFValue).init(a);
            defer cs.deinit();
            try cs.put("result", .{ .int = 0 });
            var args = std.StringHashMap(ANFValue).init(a);
            defer args.deinit();
            var ns = try computeNewState(a, &anf, "run", cs, args, &.{});
            defer ns.deinit();
            return ns.get("result").?.int;
        }
    };

    // (2 << 8) | 5 == 5   — on-chain OP_OR([0x00],[0x05]) = [0x05].
    // Buggy re-minimize path: OP_OR of empty-encoded-0 vs [0x05] length mismatch → abort.
    {
        var body = [_]ANFBinding{
            .{ .name = "c2", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c2", .right = "c8", .result_type = "int" } } },
            .{ .name = "c5", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
            .{ .name = "orr", .value = .{ .bin_op = .{ .op = "|", .left = "sh", .right = "c5", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "orr" } } },
        };
        try std.testing.expectEqual(@as(i64, 5), try H.run(allocator, &body));
    }

    // ~(2 << 8) == -127  — on-chain OP_INVERT([0x00]) = [0xff] = -127.
    // Buggy re-minimize path: ~0 with empty encoding → 0.
    {
        var body = [_]ANFBinding{
            .{ .name = "c2", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c2", .right = "c8", .result_type = "int" } } },
            .{ .name = "inv", .value = .{ .unary_op = .{ .op = "~", .operand = "sh", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "inv" } } },
        };
        try std.testing.expectEqual(@as(i64, -127), try H.run(allocator, &body));
    }

    // (256 << 8) & 256 == 0  — both operands are 2-byte; OP_AND -> [0x00,0x00].
    {
        var body = [_]ANFBinding{
            .{ .name = "c256", .value = .{ .load_const = .{ .value = .{ .int = 256 } } } },
            .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c256", .right = "c8", .result_type = "int" } } },
            .{ .name = "andd", .value = .{ .bin_op = .{ .op = "&", .left = "sh", .right = "c256", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "andd" } } },
        };
        try std.testing.expectEqual(@as(i64, 0), try H.run(allocator, &body));
    }

    // ((1 << 8) & 0) ABORTS — on-chain OP_AND([0x00],[]) length mismatch.
    // The buggy re-minimize path computed 0 & 0 == 0 (a funds-loss spend).
    {
        var body = [_]ANFBinding{
            .{ .name = "c1", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c1", .right = "c8", .result_type = "int" } } },
            .{ .name = "c0", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
            .{ .name = "andd", .value = .{ .bin_op = .{ .op = "&", .left = "sh", .right = "c0", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "andd" } } },
        };
        try std.testing.expectError(error.ScriptNumberError, H.run(allocator, &body));
    }
}

// ---------------------------------------------------------------------------
// NEW-006 — a byte-op's raw stack bytes must follow the value across an ALIAS.
//
// An ALIAS is a binding whose value IS another binding's stack slot: the
// `load_const "@ref:<name>"` every local rebind lowers to, an `if` adopting its
// taken arm's last value, a `loop` adopting its body's. The side map
// (EvalCtx.script_bytes) is keyed by the PRODUCING binding's name, so without an
// explicit carry the alias loses the width and the next length-sensitive op
// re-minimises the value — diverging from the deployed script. Port of the TS
// fix in packages/runar-sdk/src/anf-interpreter.ts (`aliasScriptBytes`).
// ---------------------------------------------------------------------------

/// Run `body` as the sole public method of a one-property contract and return
/// the final `result` (or propagate the on-chain ScriptNumberError abort).
fn runAliasBody(a: std.mem.Allocator, body: []ANFBinding) !i64 {
    var props = [_]ANFProperty{
        .{ .name = "result", .type_name = "int", .readonly = false },
    };
    var methods = [_]ANFMethod{
        .{ .name = "run", .params = &.{}, .body = body, .is_public = true },
    };
    const anf = ANFProgram{
        .contract_name = "Alias",
        .properties = &props,
        .methods = &methods,
    };
    var cs = std.StringHashMap(ANFValue).init(a);
    defer cs.deinit();
    try cs.put("result", .{ .int = 0 });
    var args = std.StringHashMap(ANFValue).init(a);
    defer args.deinit();
    var ns = try computeNewState(a, &anf, "run", cs, args, &.{});
    defer ns.deinit();
    return ns.get("result").?.int;
}

test "NEW-006 alias PROPAGATE — load_const @ref: carries the byte-op width" {
    // The shape a local rebind (`let m0 = 2n << 8n; m0 = m0 | 5n;`) lowers to.
    // On-chain: OP_OR([0x00],[0x05]) = [0x05] = 5.
    // Unfixed: `m0` has no side-map entry, so `2 << 8` re-minimises to the
    // EMPTY encoding of 0 and OP_OR aborts on the 0-vs-1 length mismatch.
    var body = [_]ANFBinding{
        .{ .name = "c2", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
        .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
        .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c2", .right = "c8", .result_type = "int" } } },
        .{ .name = "m0", .value = .{ .load_const = .{ .value = .{ .bytes = "@ref:sh" } } } },
        .{ .name = "c5", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
        .{ .name = "orr", .value = .{ .bin_op = .{ .op = "|", .left = "m0", .right = "c5", .result_type = "int" } } },
        .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "orr" } } },
    };
    try std.testing.expectEqual(@as(i64, 5), try runAliasBody(std.testing.allocator, &body));
}

test "NEW-006 alias CLEAR — a re-bound name must not inherit a dead width" {
    // `m0` is re-bound to an alias of a plain `load_const 300`, so its slot now
    // holds the minimal 2-byte [0x2c,0x01]; the stale 1-byte [0x00] left by the
    // earlier `2 << 8` binding of the SAME name must NOT be read as its width.
    // On-chain: OP_AND([0x2c,0x01],[0xff,0x00]) = [0x2c,0x00] = 44.
    //
    // HONEST NOTE: this case PASSES against the unfixed interpreter — nothing
    // keys the side map by a re-bound name yet, so the lookup already misses.
    // It is here as the guard that makes a COPY-ONLY fix go RED: copy-only
    // leaves the dead [0x00] under "m0" and OP_AND then aborts on a 1-vs-2
    // length mismatch. In TS the same shape against a 1-byte second operand
    // yields a silently WRONG value rather than an abort — the worse failure
    // the clear half exists to prevent.
    var body = [_]ANFBinding{
        .{ .name = "c2", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
        .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
        .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c2", .right = "c8", .result_type = "int" } } },
        .{ .name = "m0", .value = .{ .load_const = .{ .value = .{ .bytes = "@ref:sh" } } } },
        .{ .name = "c300", .value = .{ .load_const = .{ .value = .{ .int = 300 } } } },
        .{ .name = "m0", .value = .{ .load_const = .{ .value = .{ .bytes = "@ref:c300" } } } },
        .{ .name = "c255", .value = .{ .load_const = .{ .value = .{ .int = 255 } } } },
        .{ .name = "andd", .value = .{ .bin_op = .{ .op = "&", .left = "m0", .right = "c255", .result_type = "int" } } },
        .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "andd" } } },
    };
    try std.testing.expectEqual(@as(i64, 44), try runAliasBody(std.testing.allocator, &body));
}

test "NEW-006 alias PROPAGATE — an `if` adopts its taken arm's byte-op width" {
    // The taken arm ends in `2 << 8`; the `if` binding adopts that slot.
    var then_branch = [_]ANFBinding{
        .{ .name = "c2", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
        .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
        .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c2", .right = "c8", .result_type = "int" } } },
    };
    var else_branch = [_]ANFBinding{
        .{ .name = "z", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
    };
    var body = [_]ANFBinding{
        .{ .name = "cond", .value = .{ .load_const = .{ .value = .{ .boolean = true } } } },
        .{ .name = "iv", .value = .{ .if_node = .{ .cond = "cond", .then_branch = &then_branch, .else_branch = &else_branch } } },
        .{ .name = "c5", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
        .{ .name = "orr", .value = .{ .bin_op = .{ .op = "|", .left = "iv", .right = "c5", .result_type = "int" } } },
        .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "orr" } } },
    };
    try std.testing.expectEqual(@as(i64, 5), try runAliasBody(std.testing.allocator, &body));
}

test "NEW-006 alias PROPAGATE — a `loop` adopts its body's byte-op width" {
    // The body's last binding is `2 << 8`; the loop binding adopts it.
    var loop_body = [_]ANFBinding{
        .{ .name = "c2", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
        .{ .name = "c8", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
        .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "c2", .right = "c8", .result_type = "int" } } },
    };
    var body = [_]ANFBinding{
        .{ .name = "lv", .value = .{ .loop_node = .{ .count = 1, .iter_var = "i", .body = &loop_body } } },
        .{ .name = "c5", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
        .{ .name = "orr", .value = .{ .bin_op = .{ .op = "|", .left = "lv", .right = "c5", .result_type = "int" } } },
        .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "orr" } } },
    };
    try std.testing.expectEqual(@as(i64, 5), try runAliasBody(std.testing.allocator, &body));
}

// NEW-013 — `num2bin` sign-bit placement.
//
// The ANF interpreter models what the DEPLOYED SCRIPT computes. For negative
// values it used to set the sign bit on the last MAGNITUDE byte and pad zeros
// AFTER it, so `num2bin(-1, 2)` came out `8100` where OP_NUM2BIN yields `0180`.
// Those bytes go into the call transaction, so a legal method built a
// continuation the script rejects.
//
// Every expectation below is the output of OP_NUM2BIN on the real `@bsv/sdk`
// Spend interpreter, derived by
// `conformance/anf-interpreter/num2bin-engine-parity.test.ts`, which re-runs
// the engine live rather than trusting a table. Do NOT re-stamp these from this
// implementation's own output — that is precisely how six of seven SDKs agreed
// on the wrong answer.
test "num2bin matches OP_NUM2BIN" {
    const allocator = std.testing.allocator;

    const Case = struct { n: i64, byte_len: usize, want: []const u8, why: []const u8 };
    const cases = [_]Case{
        // Negative, padded — the NEW-013 corner. The sign bit belongs on the
        // byte that is most significant AFTER padding, not before it.
        .{ .n = -1, .byte_len = 2, .want = "0180", .why = "negative padded" },
        .{ .n = -1, .byte_len = 4, .want = "01000080", .why = "negative padded" },
        .{ .n = -1, .byte_len = 8, .want = "0100000000000080", .why = "negative padded" },
        .{ .n = -5, .byte_len = 4, .want = "05000080", .why = "negative padded" },
        .{ .n = -1000, .byte_len = 4, .want = "e8030080", .why = "negative padded" },
        .{ .n = -1000, .byte_len = 8, .want = "e803000000000080", .why = "negative padded" },
        .{ .n = -255, .byte_len = 3, .want = "ff0080", .why = "negative padded" },
        .{ .n = -256, .byte_len = 3, .want = "000180", .why = "negative padded" },
        // Negative, exact width — the minimal encoding already fills the field,
        // so it is pushed unchanged and the sign bit does not move.
        .{ .n = -1, .byte_len = 1, .want = "81", .why = "negative exact width" },
        .{ .n = -127, .byte_len = 1, .want = "ff", .why = "negative exact width" },
        .{ .n = -1000, .byte_len = 2, .want = "e883", .why = "negative exact width" },
        .{ .n = -256, .byte_len = 2, .want = "0081", .why = "negative exact width" },
        // Negative, sign-bit carry — the top magnitude byte already uses bit 7,
        // so the minimal encoding grows a byte before any padding happens.
        .{ .n = -128, .byte_len = 2, .want = "8080", .why = "negative carry, exact" },
        .{ .n = -128, .byte_len = 3, .want = "800080", .why = "negative carry, padded" },
        .{ .n = -128, .byte_len = 8, .want = "8000000000000080", .why = "negative carry, padded" },
        .{ .n = -32768, .byte_len = 3, .want = "008080", .why = "negative carry, exact" },
        .{ .n = -32768, .byte_len = 4, .want = "00800080", .why = "negative carry, padded" },
        // Positive at the same widths — must be untouched by the fix.
        .{ .n = 1, .byte_len = 1, .want = "01", .why = "positive exact width" },
        .{ .n = 1, .byte_len = 2, .want = "0100", .why = "positive padded" },
        .{ .n = 1, .byte_len = 8, .want = "0100000000000000", .why = "positive padded" },
        .{ .n = 1000, .byte_len = 2, .want = "e803", .why = "positive exact width" },
        .{ .n = 1000, .byte_len = 4, .want = "e8030000", .why = "positive padded" },
        .{ .n = 1000, .byte_len = 8, .want = "e803000000000000", .why = "positive padded" },
        .{ .n = 127, .byte_len = 1, .want = "7f", .why = "positive exact width" },
        .{ .n = 128, .byte_len = 2, .want = "8000", .why = "positive carry, exact" },
        .{ .n = 128, .byte_len = 3, .want = "800000", .why = "positive carry, padded" },
        .{ .n = 255, .byte_len = 2, .want = "ff00", .why = "positive carry, exact" },
        // Zero — an all-zero field, no sign bit anywhere.
        .{ .n = 0, .byte_len = 1, .want = "00", .why = "zero" },
        .{ .n = 0, .byte_len = 4, .want = "00000000", .why = "zero" },
        .{ .n = 0, .byte_len = 8, .want = "0000000000000000", .why = "zero" },
    };

    for (cases) |c| {
        const got = num2binHex(allocator, c.n, c.byte_len);
        switch (got) {
            .bytes => |hex| {
                defer allocator.free(hex);
                std.testing.expectEqualStrings(c.want, hex) catch |err| {
                    std.debug.print("num2bin({d}, {d}) [{s}]\n", .{ c.n, c.byte_len, c.why });
                    return err;
                };
            },
            else => return error.TestUnexpectedResult,
        }
    }

    // Non-vacuity: this table only earns its keep if it can see the pre-fix
    // answer. `8100` is exactly what this function used to return.
    const pre_fix = num2binHex(allocator, -1, 2);
    switch (pre_fix) {
        .bytes => |hex| {
            defer allocator.free(hex);
            try std.testing.expect(!std.mem.eql(u8, hex, "8100"));
        },
        else => return error.TestUnexpectedResult,
    }
}

// bin2num is this interpreter's own inverse, so this proves only
// self-consistency — it passed throughout the NEW-013 bug and is the reason
// nothing here saw it. Kept as a smoke test; "num2bin matches OP_NUM2BIN"
// above is the evidence.
test "num2bin and bin2num roundtrip (smoke test only, NOT the evidence)" {
    const allocator = std.testing.allocator;

    // num2bin(42, 4) -> hex LE with 4 bytes
    const result = num2binHex(allocator, 42, 4);
    switch (result) {
        .bytes => |hex| {
            try std.testing.expectEqual(@as(usize, 8), hex.len); // 4 bytes * 2 hex chars
            // bin2num should recover the original value
            const recovered = bin2numInt(hex);
            try std.testing.expectEqual(@as(?i64, 42), recovered);
            allocator.free(hex);
        },
        else => return error.TestUnexpectedResult,
    }

    // num2bin(-5, 4) -> negative number
    const neg_result = num2binHex(allocator, -5, 4);
    switch (neg_result) {
        .bytes => |hex| {
            const recovered = bin2numInt(hex);
            try std.testing.expectEqual(@as(?i64, -5), recovered);
            allocator.free(hex);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "parseANFFromJson simple counter" {
    const allocator = std.testing.allocator;

    const json =
        \\{"contractName":"Counter","properties":[{"name":"count","type":"bigint","readonly":false}],
        \\"methods":[{"name":"increment","params":[],"body":[
        \\{"name":"t0","value":{"kind":"load_prop","name":"count"}},
        \\{"name":"t1","value":{"kind":"load_const","value":1}},
        \\{"name":"t2","value":{"kind":"bin_op","op":"+","left":"t0","right":"t1"}},
        \\{"name":"t3","value":{"kind":"update_prop","name":"count","value":"t2"}}
        \\],"isPublic":true}]}
    ;

    // Use arena for parsing (parsed data references the arena)
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    const program = try parseANFFromJson(arena.allocator(), json);

    try std.testing.expectEqualStrings("Counter", program.contract_name);
    try std.testing.expectEqual(@as(usize, 1), program.properties.len);
    try std.testing.expectEqualStrings("count", program.properties[0].name);
    try std.testing.expectEqual(@as(usize, 1), program.methods.len);
    try std.testing.expectEqualStrings("increment", program.methods[0].name);
    try std.testing.expect(program.methods[0].is_public);
    try std.testing.expectEqual(@as(usize, 4), program.methods[0].body.len);
}

// N-282: a beyond-i64 ANF `load_const` literal (`"<digits>n"`) reached
// `parseJSONToANFValue`, and because `std.fmt.parseInt(i64, ...)` overflows
// for both the "n"-stripped and plain-numeric attempts, fell through to the
// `.bytes` branch -- so `toInt` read it as 0 and arithmetic on the literal
// silently derived a post-state the on-chain script never produces (same
// class as N-163, different entry point: N-163 covers a caller-supplied
// `StateValue.big_int` reaching `stateValueToAnf`; this item covers the same
// value arriving as an ANF literal through `parseJSONToANFValue`/`load_const`).
//
// Proves: a stateful method whose body contains a `load_const` of a
// beyond-i64 bigint literal, used as a `bin_op` operand, is refused with
// `error.ScriptNumberError` -- never silently computed as 0.
// Does not prove: arithmetic on wide values (the interpreter refuses it; the
// on-chain script computes it), or anything about the compiled script.
test "N-282: a beyond-i64 load_const literal used in arithmetic is refused, never computed as 0" {
    const allocator = std.testing.allocator;

    // 2^70 + 12345: outside i64 (max i64 is ~9.2e18).
    const json =
        \\{"contractName":"WideLiteralProbe","properties":[{"name":"count","type":"bigint","readonly":false}],
        \\"methods":[{"name":"settle","params":[],"body":[
        \\{"name":"c","value":{"kind":"load_prop","name":"count"}},
        \\{"name":"w","value":{"kind":"load_const","value":"1180591620717411315769n"}},
        \\{"name":"n","value":{"kind":"bin_op","op":"+","left":"c","right":"w"}},
        \\{"name":"u","value":{"kind":"update_prop","name":"count","value":"n"}}
        \\],"isPublic":true}]}
    ;

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    const program = try parseANFFromJson(arena.allocator(), json);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("count", .{ .int = 5 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();

    const result = computeNewState(allocator, &program, "settle", current_state, args, &.{});
    try std.testing.expectError(error.ScriptNumberError, result);
}

// ---------------------------------------------------------------------------
// Strict-mode tests
//
// Mirror the TS spec at packages/runar-sdk/src/__tests__/anf-interpreter-strict.spec.ts:
// the same Guard contract + bump(amount) shape with two asserts. Lenient mode
// must accept all inputs (the canonical pre-broadcast simulation behaviour);
// strict mode must surface failed asserts as `error.AssertionFailure`.
// ---------------------------------------------------------------------------

fn buildGuardAnf() ANFProgram {
    const props = struct {
        var p = [_]ANFProperty{
            .{ .name = "value", .type_name = "int", .readonly = false },
        };
    };
    const params = struct {
        var p = [_]ANFParam{
            .{ .name = "amount", .type_name = "int" },
        };
    };
    const body = struct {
        var b = [_]ANFBinding{
            // assert(amount > 0)
            .{ .name = "t0", .value = .{ .load_param = .{ .name = "amount" } } },
            .{ .name = "t1", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
            .{ .name = "t2", .value = .{ .bin_op = .{ .op = ">", .left = "t0", .right = "t1", .result_type = "bool" } } },
            .{ .name = "assertPositive", .value = .{ .assert_node = .{ .value = "t2" } } },
            // assert(amount < 1000)
            .{ .name = "t3", .value = .{ .load_const = .{ .value = .{ .int = 1000 } } } },
            .{ .name = "t4", .value = .{ .bin_op = .{ .op = "<", .left = "t0", .right = "t3", .result_type = "bool" } } },
            .{ .name = "assertBounded", .value = .{ .assert_node = .{ .value = "t4" } } },
            // value = value + amount
            .{ .name = "t5", .value = .{ .load_prop = .{ .name = "value" } } },
            .{ .name = "t6", .value = .{ .bin_op = .{ .op = "+", .left = "t5", .right = "t0", .result_type = "int" } } },
            .{ .name = "t7", .value = .{ .update_prop = .{ .name = "value", .value = "t6" } } },
        };
    };
    const methods = struct {
        var m = [_]ANFMethod{
            .{ .name = "bump", .params = &params.p, .body = &body.b, .is_public = true },
        };
    };
    return .{
        .contract_name = "Guard",
        .properties = &props.p,
        .methods = &methods.m,
    };
}

test "executeStrict — lenient computeNewState passes when assert would fail" {
    const allocator = std.testing.allocator;
    const anf = buildGuardAnf();

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 10 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("amount", .{ .int = 0 }); // would fail assert(amount > 0)

    var new_state = try computeNewState(allocator, &anf, "bump", current_state, args, &.{});
    defer new_state.deinit();

    // Lenient: assert is skipped, value still mutates to 10 + 0 = 10.
    try std.testing.expectEqual(@as(i64, 10), new_state.get("value").?.int);
}

test "executeStrict — strict mode passes for valid input" {
    const allocator = std.testing.allocator;
    const anf = buildGuardAnf();

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 10 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("amount", .{ .int = 5 });

    const result = try executeStrict(allocator, &anf, "bump", current_state, args, &.{});
    var state = result.state;
    defer state.deinit();
    defer {
        for (result.data_outputs) |d| allocator.free(d.script);
        allocator.free(result.data_outputs);
        for (result.raw_outputs) |d| allocator.free(d.script);
        allocator.free(result.raw_outputs);
    }

    try std.testing.expectEqual(@as(i64, 15), state.get("value").?.int);
    try std.testing.expectEqual(@as(usize, 0), result.data_outputs.len);
}

test "executeStrict — strict mode returns AssertionFailure on first failing assert" {
    const allocator = std.testing.allocator;
    const anf = buildGuardAnf();

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 10 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("amount", .{ .int = 0 }); // fails assert(amount > 0)

    const result = executeStrict(allocator, &anf, "bump", current_state, args, &.{});
    try std.testing.expectError(StrictError.AssertionFailure, result);
}

test "executeStrict — strict mode returns AssertionFailure on second failing assert" {
    const allocator = std.testing.allocator;
    const anf = buildGuardAnf();

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 10 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("amount", .{ .int = 5000 }); // fails assert(amount < 1000)

    const result = executeStrict(allocator, &anf, "bump", current_state, args, &.{});
    try std.testing.expectError(StrictError.AssertionFailure, result);
}

test "executeStrict — crypto mocks (checkSig/checkMultiSig/checkPreimage) still return true in strict" {
    // P2PKH-style guard: assert(checkSig(sig, pk)). Strict mode keeps
    // checkSig mocked, so any sig+pk pair passes — strict only enforces
    // explicit assert predicates, never crypto. Mirrors the TS spec's
    // "strict mode does NOT verify signatures" test.
    const allocator = std.testing.allocator;

    const props = struct {
        var p = [_]ANFProperty{
            .{ .name = "value", .type_name = "int", .readonly = false },
        };
    };
    const params = struct {
        var p = [_]ANFParam{
            .{ .name = "sig", .type_name = "bytes" },
            .{ .name = "pk", .type_name = "bytes" },
        };
    };
    var sig_args = [_][]const u8{ "sigArg", "pkArg" };
    const body = struct {
        var b: [6]ANFBinding = undefined;
    };
    body.b = [_]ANFBinding{
        .{ .name = "sigArg", .value = .{ .load_param = .{ .name = "sig" } } },
        .{ .name = "pkArg", .value = .{ .load_param = .{ .name = "pk" } } },
        .{ .name = "sigOk", .value = .{ .call = .{ .func = "checkSig", .args = &sig_args } } },
        .{ .name = "assertSig", .value = .{ .assert_node = .{ .value = "sigOk" } } },
        .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
        .{ .name = "upd", .value = .{ .update_prop = .{ .name = "value", .value = "one" } } },
    };
    const methods = struct {
        var m: [1]ANFMethod = undefined;
    };
    methods.m = [_]ANFMethod{
        .{ .name = "unlock", .params = &params.p, .body = &body.b, .is_public = true },
    };
    const anf = ANFProgram{
        .contract_name = "SigGuard",
        .properties = &props.p,
        .methods = &methods.m,
    };

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig", .{ .bytes = "deadbeef" });
    try args.put("pk", .{ .bytes = "cafebabe" });

    const result = try executeStrict(allocator, &anf, "unlock", current_state, args, &.{});
    var state = result.state;
    defer state.deinit();
    defer {
        for (result.data_outputs) |d| allocator.free(d.script);
        allocator.free(result.data_outputs);
        for (result.raw_outputs) |d| allocator.free(d.script);
        allocator.free(result.raw_outputs);
    }

    // checkSig mocked to true → strict assert passes → value mutates to 1.
    try std.testing.expectEqual(@as(i64, 1), state.get("value").?.int);
}

test "executeStrict — strict mode evaluates call(assert, ...) lowering" {
    // Some lowering paths emit `call(assert, predicateRef)` rather than the
    // dedicated `assert` ANF node. Strict mode covers both. Mirrors the
    // TS spec's "strict mode evaluates assert built-in call" test.
    const allocator = std.testing.allocator;

    const props = struct {
        var p = [_]ANFProperty{
            .{ .name = "value", .type_name = "int", .readonly = false },
        };
    };
    const params = struct {
        var p = [_]ANFParam{
            .{ .name = "flag", .type_name = "bool" },
        };
    };
    var call_args = [_][]const u8{"arg"};
    const body = struct {
        var b: [4]ANFBinding = undefined;
    };
    body.b = [_]ANFBinding{
        .{ .name = "arg", .value = .{ .load_param = .{ .name = "flag" } } },
        .{ .name = "callAssert", .value = .{ .call = .{ .func = "assert", .args = &call_args } } },
        .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
        .{ .name = "upd", .value = .{ .update_prop = .{ .name = "value", .value = "one" } } },
    };
    const methods = struct {
        var m: [1]ANFMethod = undefined;
    };
    methods.m = [_]ANFMethod{
        .{ .name = "check", .params = &params.p, .body = &body.b, .is_public = true },
    };
    const anf = ANFProgram{
        .contract_name = "CallAssert",
        .properties = &props.p,
        .methods = &methods.m,
    };

    // Lenient ignores the failing predicate.
    {
        var cs = std.StringHashMap(ANFValue).init(allocator);
        defer cs.deinit();
        try cs.put("value", .{ .int = 0 });
        var ar = std.StringHashMap(ANFValue).init(allocator);
        defer ar.deinit();
        try ar.put("flag", .{ .boolean = false });
        var ns = try computeNewState(allocator, &anf, "check", cs, ar, &.{});
        defer ns.deinit();
        try std.testing.expectEqual(@as(i64, 1), ns.get("value").?.int);
    }

    // Strict throws on falsy flag.
    {
        var cs = std.StringHashMap(ANFValue).init(allocator);
        defer cs.deinit();
        try cs.put("value", .{ .int = 0 });
        var ar = std.StringHashMap(ANFValue).init(allocator);
        defer ar.deinit();
        try ar.put("flag", .{ .boolean = false });
        const result = executeStrict(allocator, &anf, "check", cs, ar, &.{});
        try std.testing.expectError(StrictError.AssertionFailure, result);
    }

    // Strict passes on truthy flag.
    {
        var cs = std.StringHashMap(ANFValue).init(allocator);
        defer cs.deinit();
        try cs.put("value", .{ .int = 0 });
        var ar = std.StringHashMap(ANFValue).init(allocator);
        defer ar.deinit();
        try ar.put("flag", .{ .boolean = true });
        const result = try executeStrict(allocator, &anf, "check", cs, ar, &.{});
        var state = result.state;
        defer state.deinit();
        defer {
            for (result.data_outputs) |d| allocator.free(d.script);
            allocator.free(result.data_outputs);
            for (result.raw_outputs) |d| allocator.free(d.script);
            allocator.free(result.raw_outputs);
        }
        try std.testing.expectEqual(@as(i64, 1), state.get("value").?.int);
    }
}

// ---------------------------------------------------------------------------
// Real-crypto mode tests (executeOnChainAuthoritative)
//
// Mirror packages/runar-sdk/src/__tests__/anf-interpreter-real-crypto.spec.ts:
// the same P2PKH-like Guard contract + checkPreimage guard, with a real
// secp256k1 sign/verify round-trip and a real hash256-preimage round-trip.
// Lenient + strict suites (above) must not regress; the new mode is opt-in
// via `executeOnChainAuthoritative` and requires a 32-byte sighash.
// ---------------------------------------------------------------------------

fn buildSigGuardAnf() ANFProgram {
    const props = struct {
        var p = [_]ANFProperty{
            .{ .name = "value", .type_name = "int", .readonly = false },
        };
    };
    const params = struct {
        var p = [_]ANFParam{
            .{ .name = "sig", .type_name = "bytes" },
            .{ .name = "pk", .type_name = "bytes" },
        };
    };
    const sig_args = struct {
        var a = [_][]const u8{ "sigArg", "pkArg" };
    };
    const body = struct {
        var b: [6]ANFBinding = undefined;
    };
    body.b = [_]ANFBinding{
        .{ .name = "sigArg", .value = .{ .load_param = .{ .name = "sig" } } },
        .{ .name = "pkArg", .value = .{ .load_param = .{ .name = "pk" } } },
        .{ .name = "sigOk", .value = .{ .call = .{ .func = "checkSig", .args = &sig_args.a } } },
        .{ .name = "assertSig", .value = .{ .assert_node = .{ .value = "sigOk" } } },
        .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
        .{ .name = "upd", .value = .{ .update_prop = .{ .name = "value", .value = "one" } } },
    };
    const methods = struct {
        var m: [1]ANFMethod = undefined;
    };
    methods.m = [_]ANFMethod{
        .{ .name = "unlock", .params = &params.p, .body = &body.b, .is_public = true },
    };
    return .{
        .contract_name = "SigGuard",
        .properties = &props.p,
        .methods = &methods.m,
    };
}

fn buildPreimageGuardAnf() ANFProgram {
    const props = struct {
        var p = [_]ANFProperty{
            .{ .name = "value", .type_name = "int", .readonly = false },
        };
    };
    const params = struct {
        var p = [_]ANFParam{
            .{ .name = "preimage", .type_name = "SigHashPreimage" },
        };
    };
    const call_args = struct {
        var a = [_][]const u8{"preArg"};
    };
    const body = struct {
        var b: [5]ANFBinding = undefined;
    };
    body.b = [_]ANFBinding{
        .{ .name = "preArg", .value = .{ .load_param = .{ .name = "preimage" } } },
        .{ .name = "preOk", .value = .{ .call = .{ .func = "checkPreimage", .args = &call_args.a } } },
        .{ .name = "assertPre", .value = .{ .assert_node = .{ .value = "preOk" } } },
        .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
        .{ .name = "upd", .value = .{ .update_prop = .{ .name = "value", .value = "one" } } },
    };
    const methods = struct {
        var m: [1]ANFMethod = undefined;
    };
    methods.m = [_]ANFMethod{
        .{ .name = "unlock", .params = &params.p, .body = &body.b, .is_public = true },
    };
    return .{
        .contract_name = "PreimageGuard",
        .properties = &props.p,
        .methods = &methods.m,
    };
}

/// Compute a deterministic 32-byte digest used as the test sighash.
fn deterministicSighash() [32]u8 {
    const msg = "runar-zig-anf-real-crypto-test";
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(msg, &digest, .{});
    return digest;
}

/// Hex-encode a byte buffer into a caller-allocated buffer (lowercase).
fn hexEncode(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, bytes.len * 2);
    _ = try bsvz.primitives.hex.encodeLower(bytes, out);
    return out;
}

/// Hex-encode a bare DER signature in checksig format: DER plus a 0x41
/// (SIGHASH_ALL|FORKID) sighash-type byte. On-chain mode aborts on bare DER,
/// as OP_CHECKSIG does (N-255).
fn hexEncodeChecksig(allocator: std.mem.Allocator, der: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, der.len * 2 + 2);
    _ = try bsvz.primitives.hex.encodeLower(der, out[0 .. der.len * 2]);
    out[der.len * 2] = '4';
    out[der.len * 2 + 1] = '1';
    return out;
}

test "executeOnChainAuthoritative — checkSig passes with a real signature" {
    const allocator = std.testing.allocator;
    const anf = buildSigGuardAnf();

    const sighash = deterministicSighash();
    var priv_bytes: [32]u8 = undefined;
    @memset(&priv_bytes, 0xaa);
    priv_bytes[0] = 0x01; // ensure non-zero, well within range
    const priv = try bsvz.crypto.PrivateKey.fromBytes(priv_bytes);
    const pub_key = try priv.publicKey();
    const sig = try priv.signDigest256(sighash);

    const sig_hex = try hexEncodeChecksig(allocator, sig.asSlice());
    defer allocator.free(sig_hex);
    const pk_hex = try hexEncode(allocator, &pub_key.bytes);
    defer allocator.free(pk_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig", .{ .bytes = sig_hex });
    try args.put("pk", .{ .bytes = pk_hex });

    const result = try executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash },
    );
    var state = result.state;
    defer state.deinit();
    defer {
        for (result.data_outputs) |d| allocator.free(d.script);
        allocator.free(result.data_outputs);
        for (result.raw_outputs) |d| allocator.free(d.script);
        allocator.free(result.raw_outputs);
    }
    try std.testing.expectEqual(@as(i64, 1), state.get("value").?.int);
}

test "executeOnChainAuthoritative — checkSig fails with a corrupted signature" {
    const allocator = std.testing.allocator;
    const anf = buildSigGuardAnf();

    const sighash = deterministicSighash();
    var priv_bytes: [32]u8 = undefined;
    @memset(&priv_bytes, 0xaa);
    priv_bytes[0] = 0x01;
    const priv = try bsvz.crypto.PrivateKey.fromBytes(priv_bytes);
    const pub_key = try priv.publicKey();
    const sig = try priv.signDigest256(sighash);

    var sig_bytes_buf: [128]u8 = undefined;
    @memcpy(sig_bytes_buf[0..sig.asSlice().len], sig.asSlice());
    const sig_slice = sig_bytes_buf[0..sig.asSlice().len];
    sig_slice[sig_slice.len - 1] ^= 0xff; // corrupt the last byte of S

    const sig_hex = try hexEncodeChecksig(allocator, sig_slice);
    defer allocator.free(sig_hex);
    const pk_hex = try hexEncode(allocator, &pub_key.bytes);
    defer allocator.free(pk_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig", .{ .bytes = sig_hex });
    try args.put("pk", .{ .bytes = pk_hex });

    const result = executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash },
    );
    // N-198: a NON-EMPTY signature that does not verify aborts the script
    // under NULLFAIL (BIP146) on a node, so the refusal comes through the
    // opcode-abort channel, not an assert on a pushed false.
    try std.testing.expectError(StrictError.ScriptNumberError, result);
}

// F-242 (CL-BUG-160): strict DER (BIP66). conformance/sdk-der/vectors.json
// is the cross-tier vector set: every ok=false entry re-encodes a valid
// signature's (r, s), so only the encoding can make it fail. This path parsed
// through bsvz's lax DER reader, which strips any number of leading 0x00
// bytes, ignores the sign bit and ignores bytes after the SEQUENCE.
//
// Proves: executeOnChainAuthoritative's checkSig reaches the fixture verdict
// on every vector, each in checksig format (DER + one sighash-type byte,
// N-255). Does not prove builtins.checkSig (tested in builtins.zig)
// or the envelope path (sdk_envelope_interop_test.zig replays the der-*
// rejection vectors).
test "executeOnChainAuthoritative — checkSig applies strict DER to every sdk-der vector (F-242)" {
    const allocator = std.testing.allocator;
    const anf = buildSigGuardAnf();

    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "../../conformance/sdk-der/vectors.json", allocator, .limited(1024 * 1024));
    defer allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const pk_hex = parsed.value.object.get("pubkey").?.string;
    const vectors = parsed.value.object.get("vectors").?.array;
    try std.testing.expect(vectors.items.len > 0);

    for (vectors.items) |v| {
        const id = v.object.get("id").?.string;
        const want_ok = v.object.get("ok").?.bool;
        var sighash: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&sighash, v.object.get("digest").?.string);

        var current_state = std.StringHashMap(ANFValue).init(allocator);
        defer current_state.deinit();
        try current_state.put("value", .{ .int = 0 });
        var args = std.StringHashMap(ANFValue).init(allocator);
        defer args.deinit();
        // In checksig format: a bare-DER vector gets a 0x41 sighash-type byte
        // (N-255: bare DER aborts in on-chain mode before the encoding under
        // test is reached).
        const sig_raw = v.object.get("sig").?.string;
        const sig_len = sig_raw.len / 2;
        const seq_len = try std.fmt.parseInt(usize, sig_raw[2..4], 16);
        const sig_hex = if (sig_len == seq_len + 3)
            try allocator.dupe(u8, sig_raw)
        else
            try std.fmt.allocPrint(allocator, "{s}41", .{sig_raw});
        defer allocator.free(sig_hex);
        try args.put("sig", .{ .bytes = sig_hex });
        try args.put("pk", .{ .bytes = pk_hex });

        const result = executeOnChainAuthoritative(
            allocator, &anf, "unlock", current_state, args, &.{},
            .{ .sighash = sighash },
        );
        if (result) |res| {
            var state = res.state;
            defer state.deinit();
            for (res.data_outputs) |d| allocator.free(d.script);
            allocator.free(res.data_outputs);
            for (res.raw_outputs) |d| allocator.free(d.script);
            allocator.free(res.raw_outputs);
            if (!want_ok) {
                std.debug.print("F-242: {s} verified, want refused\n", .{id});
                return error.TestUnexpectedResult;
            }
        } else |err| {
            // N-197: a non-strict-DER signature ABORTS OP_CHECKSIG, so the
            // refusal comes through the opcode-abort channel, not an assert.
            if (want_ok or err != StrictError.ScriptNumberError) {
                std.debug.print("F-242: {s} -> {s}, want ok={}\n", .{ id, @errorName(err), want_ok });
                return error.TestUnexpectedResult;
            }
        }
    }
}

test "executeOnChainAuthoritative — checkPreimage passes when hash256(preimage) == sighash" {
    const allocator = std.testing.allocator;
    const anf = buildPreimageGuardAnf();

    // The contract's whole code is OP_1; the state after it is value = 0.
    // Pre-broadcast simulation: caller knows both the preimage they'll push on
    // the stack and the on-chain sighash that must equal hash256(preimage).
    var artifact = try sdk_types.RunarArtifact.fromJson(allocator,
        \\{"contractName": "PreimageGuard", "script": "51", "abi": {"constructor": {"params": []},
        \\ "methods": [{"name": "unlock", "isPublic": true,
        \\              "params": [{"name": "preimage", "type": "SigHashPreimage"}]}]}}
    );
    defer artifact.deinit();
    const preimage_bytes = [_]u8{0} ** 104 ++ [_]u8{ 0x0a, 0x51, 0x6a } ++ [_]u8{0} ** 56 ++ [_]u8{ 0x41, 0, 0, 0 };
    var first: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&preimage_bytes, &first, .{});
    var sighash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&first, &sighash, .{});

    const pre_hex = try hexEncode(allocator, &preimage_bytes);
    defer allocator.free(pre_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("preimage", .{ .bytes = pre_hex });

    const result = try executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash, .artifact = &artifact },
    );
    var state = result.state;
    defer state.deinit();
    defer {
        for (result.data_outputs) |d| allocator.free(d.script);
        allocator.free(result.data_outputs);
        for (result.raw_outputs) |d| allocator.free(d.script);
        allocator.free(result.raw_outputs);
    }
    try std.testing.expectEqual(@as(i64, 1), state.get("value").?.int);
}

test "executeOnChainAuthoritative — checkPreimage fails with the wrong preimage" {
    const allocator = std.testing.allocator;
    const anf = buildPreimageGuardAnf();

    const preimage_bytes = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    var first: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&preimage_bytes, &first, .{});
    var sighash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&first, &sighash, .{});

    // Hand the interpreter a different preimage — its hash256 won't match
    // the supplied sighash, so checkPreimage returns false and the assert
    // trips.
    const wrong_pre = [_]u8{ 0x01, 0x02, 0x03, 0x04 };
    const wrong_hex = try hexEncode(allocator, &wrong_pre);
    defer allocator.free(wrong_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("preimage", .{ .bytes = wrong_hex });

    const result = executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash },
    );
    try std.testing.expectError(StrictError.AssertionFailure, result);
}

// F-1630: the two tests above use `call(checkPreimage)`, which only a contract
// that calls checkPreimage itself has. The compiler puts these eight
// bindings, with a `check_preimage` node, at the start of every stateful method.
//
// Proves: with real crypto that node does not accept a wrong preimage, and
// without it the node is mocked. Does NOT prove that a right preimage is
// accepted; sdk_f0227_onchain_preimage_test.zig does.
test "executeOnChainAuthoritative — the compiler's check_preimage node never accepts a wrong preimage" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const anf = try parseANFFromJson(a,
        \\{"contractName":"C","properties":[{"name":"value","type":"bigint","readonly":false}],"methods":[
        \\{"name":"m","isPublic":true,"params":[{"name":"txPreimage","type":"SigHashPreimage"}],"body":[
        \\{"name":"t0","value":{"kind":"load_param","name":"txPreimage"}},
        \\{"name":"t1","value":{"kind":"check_preimage","preimage":"t0"}},
        \\{"name":"t2","value":{"kind":"assert","value":"t1"}},
        \\{"name":"t3","value":{"kind":"load_param","name":"txPreimage"}},
        \\{"name":"t4","value":{"kind":"call","func":"extractSigHashType","args":["t3"]}},
        \\{"name":"t5","value":{"kind":"load_const","value":65}},
        \\{"name":"t6","value":{"kind":"bin_op","op":"===","left":"t4","right":"t5"}},
        \\{"name":"t7","value":{"kind":"assert","value":"t6"}},
        \\{"name":"t8","value":{"kind":"load_const","value":"1n"}},
        \\{"name":"t9","value":{"kind":"update_prop","name":"value","value":"t8"}}]}]}
    );
    try std.testing.expect(detectAutoInjectedPrologue(anf.methods[0].body));
    var state = std.StringHashMap(ANFValue).init(a);
    try state.put("value", .{ .int = 0 });
    var args = std.StringHashMap(ANFValue).init(a);
    try args.put("txPreimage", .{ .bytes = "01020304" });
    try std.testing.expectError(StrictError.AssertionFailure, executeOnChainAuthoritative(
        a, &anf, "m", state, args, &.{},
        .{ .sighash = deterministicSighash() },
    ));
    const mocked = try executeStrict(a, &anf, "m", state, args, &.{});
    try std.testing.expectEqual(@as(i64, 1), mocked.state.get("value").?.int);
}

test "executeOnChainAuthoritative — lenient + strict modes still mock checkSig" {
    // Sanity check: lenient and strict (without real_crypto) MUST keep
    // mocking checkSig so the existing 35-test SDK test surface doesn't
    // regress when the new mode lands.
    const allocator = std.testing.allocator;
    const anf = buildSigGuardAnf();

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig", .{ .bytes = "deadbeef" });
    try args.put("pk", .{ .bytes = "cafebabe" });

    // Lenient: no asserts enforced, value still mutates.
    {
        var ns = try computeNewState(allocator, &anf, "unlock", current_state, args, &.{});
        defer ns.deinit();
        try std.testing.expectEqual(@as(i64, 1), ns.get("value").?.int);
    }

    // Strict (no real_crypto): assert(checkSig(...)) — checkSig still
    // mock-true, so the assert holds and value mutates.
    {
        const r = try executeStrict(allocator, &anf, "unlock", current_state, args, &.{});
        var state = r.state;
        defer state.deinit();
        defer {
            for (r.data_outputs) |d| allocator.free(d.script);
            allocator.free(r.data_outputs);
            for (r.raw_outputs) |d| allocator.free(d.script);
            allocator.free(r.raw_outputs);
        }
        try std.testing.expectEqual(@as(i64, 1), state.get("value").?.int);
    }
}

// ---------------------------------------------------------------------------
// Multisig real-crypto tests.
//
// `buildMultiSigGuardAnf` constructs an ANF body that loads `sig0`, `pk0`,
// `pk1` from method params, builds two `array_literal` bindings (`sigsArr`,
// `pksArr`), passes them to `checkMultiSig`, and asserts the result.
// 1-of-2: the lone `sig0` must verify against `pk0` OR `pk1`. With the
// real-crypto path enabled, the iteration is left-to-right: try sig0 vs
// pk0, advance pk_idx, try sig0 vs pk1, etc. (mirrors OP_CHECKMULTISIG).
// ---------------------------------------------------------------------------

fn buildMultiSigGuardAnf() ANFProgram {
    const props = struct {
        var p = [_]ANFProperty{
            .{ .name = "value", .type_name = "int", .readonly = false },
        };
    };
    const params = struct {
        var p = [_]ANFParam{
            .{ .name = "sig0", .type_name = "bytes" },
            .{ .name = "pk0", .type_name = "bytes" },
            .{ .name = "pk1", .type_name = "bytes" },
        };
    };
    const sigs_elems = struct {
        var e = [_][]const u8{"sig0Arg"};
    };
    const pks_elems = struct {
        var e = [_][]const u8{ "pk0Arg", "pk1Arg" };
    };
    const multi_args = struct {
        var a = [_][]const u8{ "sigsArr", "pksArr" };
    };
    const body = struct {
        var b: [9]ANFBinding = undefined;
    };
    body.b = [_]ANFBinding{
        .{ .name = "sig0Arg", .value = .{ .load_param = .{ .name = "sig0" } } },
        .{ .name = "pk0Arg", .value = .{ .load_param = .{ .name = "pk0" } } },
        .{ .name = "pk1Arg", .value = .{ .load_param = .{ .name = "pk1" } } },
        .{ .name = "sigsArr", .value = .{ .array_literal = .{ .elements = &sigs_elems.e } } },
        .{ .name = "pksArr", .value = .{ .array_literal = .{ .elements = &pks_elems.e } } },
        .{ .name = "multiOk", .value = .{ .call = .{ .func = "checkMultiSig", .args = &multi_args.a } } },
        .{ .name = "assertMulti", .value = .{ .assert_node = .{ .value = "multiOk" } } },
        .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
        .{ .name = "upd", .value = .{ .update_prop = .{ .name = "value", .value = "one" } } },
    };
    const methods = struct {
        var m: [1]ANFMethod = undefined;
    };
    methods.m = [_]ANFMethod{
        .{ .name = "unlock", .params = &params.p, .body = &body.b, .is_public = true },
    };
    return .{
        .contract_name = "MultiSigGuard",
        .properties = &props.p,
        .methods = &methods.m,
    };
}

test "executeOnChainAuthoritative — checkMultiSig 1-of-2 passes when sig matches second pk" {
    const allocator = std.testing.allocator;
    const anf = buildMultiSigGuardAnf();

    const sighash = deterministicSighash();

    // Two keys: priv0 unrelated, priv1 the actual signer.
    var priv0_bytes: [32]u8 = undefined;
    @memset(&priv0_bytes, 0x11);
    priv0_bytes[0] = 0x01;
    var priv1_bytes: [32]u8 = undefined;
    @memset(&priv1_bytes, 0x22);
    priv1_bytes[0] = 0x01;
    const priv0 = try bsvz.crypto.PrivateKey.fromBytes(priv0_bytes);
    const priv1 = try bsvz.crypto.PrivateKey.fromBytes(priv1_bytes);
    const pub0 = try priv0.publicKey();
    const pub1 = try priv1.publicKey();
    const sig1 = try priv1.signDigest256(sighash);

    const sig1_hex = try hexEncodeChecksig(allocator, sig1.asSlice());
    defer allocator.free(sig1_hex);
    const pk0_hex = try hexEncode(allocator, &pub0.bytes);
    defer allocator.free(pk0_hex);
    const pk1_hex = try hexEncode(allocator, &pub1.bytes);
    defer allocator.free(pk1_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig0", .{ .bytes = sig1_hex });
    try args.put("pk0", .{ .bytes = pk0_hex });
    try args.put("pk1", .{ .bytes = pk1_hex });

    const result = try executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash },
    );
    var state = result.state;
    defer state.deinit();
    defer {
        for (result.data_outputs) |d| allocator.free(d.script);
        allocator.free(result.data_outputs);
        for (result.raw_outputs) |d| allocator.free(d.script);
        allocator.free(result.raw_outputs);
    }
    try std.testing.expectEqual(@as(i64, 1), state.get("value").?.int);
}

test "executeOnChainAuthoritative — checkMultiSig 1-of-2 aborts (NULLFAIL) when sig matches no pk" {
    const allocator = std.testing.allocator;
    const anf = buildMultiSigGuardAnf();

    const sighash = deterministicSighash();

    // Sign with a third key that isn't in the pks set; multisig must reject.
    var priv0_bytes: [32]u8 = undefined;
    @memset(&priv0_bytes, 0x11);
    priv0_bytes[0] = 0x01;
    var priv1_bytes: [32]u8 = undefined;
    @memset(&priv1_bytes, 0x22);
    priv1_bytes[0] = 0x01;
    var priv2_bytes: [32]u8 = undefined;
    @memset(&priv2_bytes, 0x33);
    priv2_bytes[0] = 0x01;
    const priv0 = try bsvz.crypto.PrivateKey.fromBytes(priv0_bytes);
    const priv1 = try bsvz.crypto.PrivateKey.fromBytes(priv1_bytes);
    const priv2 = try bsvz.crypto.PrivateKey.fromBytes(priv2_bytes);
    const pub0 = try priv0.publicKey();
    const pub1 = try priv1.publicKey();
    const sig2 = try priv2.signDigest256(sighash);

    const sig2_hex = try hexEncodeChecksig(allocator, sig2.asSlice());
    defer allocator.free(sig2_hex);
    const pk0_hex = try hexEncode(allocator, &pub0.bytes);
    defer allocator.free(pk0_hex);
    const pk1_hex = try hexEncode(allocator, &pub1.bytes);
    defer allocator.free(pk1_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig0", .{ .bytes = sig2_hex });
    try args.put("pk0", .{ .bytes = pk0_hex });
    try args.put("pk1", .{ .bytes = pk1_hex });

    const result = executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash },
    );
    // N-259: the check fails with a non-empty signature, which a node aborts
    // under NULLFAIL (BIP146) rather than push false.
    try std.testing.expectError(StrictError.ScriptNumberError, result);
}

test "executeOnChainAuthoritative — checkMultiSig real-crypto rejects an empty signature" {
    // An empty signature is a well-formed "no": the check gives false, with no
    // NULLFAIL abort. The non-array arms are tested below (F-1630).
    const allocator = std.testing.allocator;
    const anf = buildMultiSigGuardAnf();
    const sighash = deterministicSighash();

    var priv0_bytes: [32]u8 = undefined;
    @memset(&priv0_bytes, 0x11);
    priv0_bytes[0] = 0x01;
    const priv0 = try bsvz.crypto.PrivateKey.fromBytes(priv0_bytes);
    const pub0 = try priv0.publicKey();
    const pk0_hex = try hexEncode(allocator, &pub0.bytes);
    defer allocator.free(pk0_hex);

    var current_state = std.StringHashMap(ANFValue).init(allocator);
    defer current_state.deinit();
    try current_state.put("value", .{ .int = 0 });

    var args = std.StringHashMap(ANFValue).init(allocator);
    defer args.deinit();
    try args.put("sig0", .{ .bytes = "" });
    try args.put("pk0", .{ .bytes = pk0_hex });
    try args.put("pk1", .{ .bytes = pk0_hex });

    const result = executeOnChainAuthoritative(
        allocator, &anf, "unlock", current_state, args, &.{},
        .{ .sighash = sighash },
    );
    try std.testing.expectError(StrictError.AssertionFailure, result);
}

test "F-1630: verifyMultiSigReal refuses a signature or key operand that is not an array" {
    const allocator = std.testing.allocator;
    const empty = [_]ANFValue{};
    const list = ANFValue{ .array = &empty };
    const bytes = ANFValue{ .bytes = "" };
    const sighash = deterministicSighash();
    try std.testing.expectEqual(@as(?bool, false), verifyMultiSigReal(allocator, bytes, list, sighash));
    try std.testing.expectEqual(@as(?bool, false), verifyMultiSigReal(allocator, list, bytes, sighash));
    try std.testing.expectEqual(@as(?bool, false), verifyMultiSigReal(allocator, anf_none, anf_none, sighash));
    // Control: with two arrays, 0-of-0 is true, so the shape made the answers false.
    try std.testing.expectEqual(@as(?bool, true), verifyMultiSigReal(allocator, list, list, sighash));
}

test "numeric consumers reject non-minimal threaded operands (fRequireMinimal)" {
    // A shift/bitwise result keeps its operand's byte LENGTH, so `1 >> 1` leaves
    // the 1-byte `[0x00]` — a NON-minimal zero (minimal zero is empty). Every
    // NUMERIC consumer on-chain (OP_ADD/OP_SUB/OP_MUL/OP_DIV/OP_MOD,
    // OP_NUMEQUAL and the relational ops, and a shift's COUNT operand) decodes
    // with fRequireMinimal = true and ABORTS on that encoding. Threading the
    // real bytes but then reading only the decoded value re-minimises `[0x00]`
    // to `0`, so the interpreter reports a VALID spend for a script that aborts
    // on chain — the deployed UTXO is permanently unspendable.
    //
    // The byte-array ops `& | ^` and a shift's VALUE operand legitimately take
    // non-minimal bytes (they only require equal length) and must stay working;
    // the controls below pin that.
    const allocator = std.testing.allocator;

    const H = struct {
        // Run a one-method contract whose body stores its result into the
        // mutable `result` property; return that value, or propagate the
        // on-chain abort.
        fn run(a: std.mem.Allocator, body: []ANFBinding) !ANFValue {
            var props = [_]ANFProperty{
                .{ .name = "result", .type_name = "bool", .readonly = false },
            };
            var methods = [_]ANFMethod{
                .{ .name = "run", .params = &.{}, .body = body, .is_public = true },
            };
            const anf = ANFProgram{ .contract_name = "Minimal", .properties = &props, .methods = &methods };
            var cs = std.StringHashMap(ANFValue).init(a);
            defer cs.deinit();
            try cs.put("result", .{ .boolean = false });
            var args = std.StringHashMap(ANFValue).init(a);
            defer args.deinit();
            var ns = try computeNewState(a, &anf, "run", cs, args, &.{});
            defer ns.deinit();
            return ns.get("result").?;
        }
    };

    // `(1 >> 1) === 0` ABORTS — OP_NUMEQUAL on the non-minimal [0x00].
    // The buggy path decoded [0x00] to 0 and answered `true` (a funds-loss
    // spend: off-chain valid, on-chain "non-minimally encoded script number").
    {
        var body = [_]ANFBinding{
            .{ .name = "n", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = ">>", .left = "n", .right = "one", .result_type = "int" } } },
            .{ .name = "z", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
            .{ .name = "eq", .value = .{ .bin_op = .{ .op = "===", .left = "sh", .right = "z", .result_type = "bool" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "eq" } } },
        };
        try std.testing.expectError(error.ScriptNumberError, H.run(allocator, &body));
    }

    // `(1 >> 1) + 0` ABORTS — OP_ADD is a numeric consumer too.
    {
        var body = [_]ANFBinding{
            .{ .name = "n", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = ">>", .left = "n", .right = "one", .result_type = "int" } } },
            .{ .name = "z", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
            .{ .name = "sum", .value = .{ .bin_op = .{ .op = "+", .left = "sh", .right = "z", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "sum" } } },
        };
        try std.testing.expectError(error.ScriptNumberError, H.run(allocator, &body));
    }

    // `4 >> (1 >> 1)` ABORTS — a shift's COUNT operand is read as a number, so
    // the non-minimal [0x00] count aborts even though the VALUE operand may be
    // non-minimal.
    {
        var body = [_]ANFBinding{
            .{ .name = "n", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "cnt", .value = .{ .bin_op = .{ .op = ">>", .left = "n", .right = "one", .result_type = "int" } } },
            .{ .name = "four", .value = .{ .load_const = .{ .value = .{ .int = 4 } } } },
            .{ .name = "sh2", .value = .{ .bin_op = .{ .op = ">>", .left = "four", .right = "cnt", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "sh2" } } },
        };
        try std.testing.expectError(error.ScriptNumberError, H.run(allocator, &body));
    }

    // CONTROL — a shift whose result IS minimal stays accepted: `2 >> 1` leaves
    // [0x01], the minimal encoding of 1, so OP_NUMEQUAL is happy.
    {
        var body = [_]ANFBinding{
            .{ .name = "two", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = ">>", .left = "two", .right = "one", .result_type = "int" } } },
            .{ .name = "c1", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "eq", .value = .{ .bin_op = .{ .op = "===", .left = "sh", .right = "c1", .result_type = "bool" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "eq" } } },
        };
        const v = try H.run(allocator, &body);
        try std.testing.expectEqual(true, v.boolean);
    }

    // CONTROL — `& | ^` still take non-minimal equal-length operands:
    // `(2 << 8) | 5` ORs the non-minimal [0x00] with [0x05] to give [0x05],
    // which IS minimal for 5, so the following `=== 5` accepts. Pinned by
    // conformance/fuzz-regressions/entries/2026-07-14-chained-shift-or-nonminimal
    // — a fix that rejects this is WRONG.
    {
        var body = [_]ANFBinding{
            .{ .name = "two", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "eight", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "two", .right = "eight", .result_type = "int" } } },
            .{ .name = "five", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
            .{ .name = "orr", .value = .{ .bin_op = .{ .op = "|", .left = "sh", .right = "five", .result_type = "int" } } },
            .{ .name = "c5", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
            .{ .name = "eq", .value = .{ .bin_op = .{ .op = "===", .left = "orr", .right = "c5", .result_type = "bool" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "eq" } } },
        };
        const v = try H.run(allocator, &body);
        try std.testing.expectEqual(true, v.boolean);
    }
}

test "unary ops and numeric builtins reject non-minimal threaded operands" {
    // The binary-op gate above only sees a value consumed by a BINARY numeric
    // op. A non-minimal shift result can also reach a UNARY op or a numeric
    // BUILTIN without passing through one, and those opcodes decode with
    // fRequireMinimal = true as well:
    //
    //   abs(n >> 1)    OP_ABS
    //   bool(n >> 1)   OP_0NOTEQUAL
    //   !(n >> 1)      OP_NOT
    //   -(n >> 1)      OP_NEGATE
    //
    // With n = 1 the shift leaves the 1-byte [0x00]. Reading only the decoded
    // value re-minimises it to 0, reports a VALID spend, and the deployed
    // script aborts — the UTXO is permanently unspendable.
    //
    // Mirrors the TS reference widening at the `toBigInt` / `toBool` funnels in
    // packages/runar-testing/src/interpreter/interpreter.ts.
    const allocator = std.testing.allocator;

    const H = struct {
        fn run(a: std.mem.Allocator, body: []ANFBinding) !ANFValue {
            var props = [_]ANFProperty{
                .{ .name = "result", .type_name = "int", .readonly = false },
            };
            var methods = [_]ANFMethod{
                .{ .name = "run", .params = &.{}, .body = body, .is_public = true },
            };
            const anf = ANFProgram{ .contract_name = "UnaryMinimal", .properties = &props, .methods = &methods };
            var cs = std.StringHashMap(ANFValue).init(a);
            defer cs.deinit();
            try cs.put("result", .{ .int = 0 });
            var args = std.StringHashMap(ANFValue).init(a);
            defer args.deinit();
            var ns = try computeNewState(a, &anf, "run", cs, args, &.{});
            defer ns.deinit();
            return ns.get("result").?;
        }

        // `sh` = 1 >> 1 -> raw stack bytes [0x00]; `z` = 0; `one` = 1.
        fn prefix() [5]ANFBinding {
            return .{
                .{ .name = "n", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
                .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
                .{ .name = "sh", .value = .{ .bin_op = .{ .op = ">>", .left = "n", .right = "one", .result_type = "int" } } },
                .{ .name = "z", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
                .{ .name = "u0", .value = .{ .load_const = .{ .value = .{ .int = 0 } } } },
            };
        }
    };

    // Every numeric BUILTIN reads its operand through the same fRequireMinimal
    // decode a binary numeric op does, so a non-minimal argument must ABORT.
    {
        const one_arg = [_][]const u8{"sh"};
        const two_arg_left = [_][]const u8{ "sh", "one" };
        const two_arg_right = [_][]const u8{ "one", "sh" };
        const three_arg = [_][]const u8{ "sh", "z", "one" };

        const tails = [_]ANFNode{
            .{ .call = .{ .func = "abs", .args = &one_arg } },
            .{ .call = .{ .func = "bool", .args = &one_arg } },
            .{ .call = .{ .func = "sign", .args = &one_arg } },
            .{ .call = .{ .func = "min", .args = &two_arg_left } },
            .{ .call = .{ .func = "min", .args = &two_arg_right } },
            .{ .call = .{ .func = "max", .args = &two_arg_left } },
            .{ .call = .{ .func = "within", .args = &three_arg } },
            .{ .call = .{ .func = "safediv", .args = &two_arg_left } },
            .{ .call = .{ .func = "clamp", .args = &three_arg } },
            .{ .unary_op = .{ .op = "-", .operand = "sh", .result_type = "int" } },
            .{ .unary_op = .{ .op = "!", .operand = "sh", .result_type = "bool" } },
        };

        for (tails) |tail| {
            var body: [7]ANFBinding = undefined;
            const pre = H.prefix();
            @memcpy(body[0..5], &pre);
            body[5] = .{ .name = "r", .value = tail };
            body[6] = .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "z" } } };
            try std.testing.expectError(error.ScriptNumberError, H.run(allocator, &body));
        }
    }

    // The shape the lowering actually emits: a named local is an `@ref:` alias,
    // so the alias must carry the threaded bytes into the builtin.
    {
        const one_arg = [_][]const u8{"s"};
        var body = [_]ANFBinding{
            .{ .name = "n", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = ">>", .left = "n", .right = "one", .result_type = "int" } } },
            .{ .name = "s", .value = .{ .load_const = .{ .value = .{ .bytes = "@ref:sh" } } } },
            .{ .name = "r", .value = .{ .call = .{ .func = "abs", .args = &one_arg } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "r" } } },
        };
        try std.testing.expectError(error.ScriptNumberError, H.run(allocator, &body));
    }
}

test "unary/builtin minimal-encoding controls stay accepted" {
    // CONTROLS for the widened gate. These must be green BEFORE and AFTER the
    // widening — they pin the spends the chain accepts, so a fix that rejects
    // any of them is WRONG. Kept in their own test block so the abort cases
    // above (which bail the block on first failure) cannot mask them.
    const allocator = std.testing.allocator;

    const H = struct {
        fn run(a: std.mem.Allocator, body: []ANFBinding) !ANFValue {
            var props = [_]ANFProperty{
                .{ .name = "result", .type_name = "int", .readonly = false },
            };
            var methods = [_]ANFMethod{
                .{ .name = "run", .params = &.{}, .body = body, .is_public = true },
            };
            const anf = ANFProgram{ .contract_name = "UnaryControls", .properties = &props, .methods = &methods };
            var cs = std.StringHashMap(ANFValue).init(a);
            defer cs.deinit();
            try cs.put("result", .{ .int = 0 });
            var args = std.StringHashMap(ANFValue).init(a);
            defer args.deinit();
            var ns = try computeNewState(a, &anf, "run", cs, args, &.{});
            defer ns.deinit();
            return ns.get("result").?;
        }
    };

    // CONTROL — a MINIMAL operand through a builtin still spends: `2 >> 1`
    // leaves [0x01], the minimal encoding of 1, so OP_ABS is legal.
    {
        const one_arg = [_][]const u8{"sh"};
        var body = [_]ANFBinding{
            .{ .name = "two", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "one", .value = .{ .load_const = .{ .value = .{ .int = 1 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = ">>", .left = "two", .right = "one", .result_type = "int" } } },
            .{ .name = "r", .value = .{ .call = .{ .func = "abs", .args = &one_arg } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "r" } } },
        };
        const v = try H.run(allocator, &body);
        try std.testing.expectEqual(@as(i64, 1), v.int);
    }

    // CONTROL — `~` is a byte op with its own path and must NOT be gated:
    // `~(2 << 8)` inverts the non-minimal [0x00] to [0xff] = -127.
    {
        var body = [_]ANFBinding{
            .{ .name = "two", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "eight", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "two", .right = "eight", .result_type = "int" } } },
            .{ .name = "inv", .value = .{ .unary_op = .{ .op = "~", .operand = "sh", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "inv" } } },
        };
        const v = try H.run(allocator, &body);
        try std.testing.expectEqual(@as(i64, -127), v.int);
    }

}

test "@ref: alias carries the threaded stack bytes" {
    // An @ref: alias is a pure rename — the lowering emits one for every named
    // local, so almost every byte-op result passes through one before reaching
    // a consumer. It occupies the SAME stack bytes as its target, but the side
    // map is keyed by binding name, so an alias that creates no entry drops the
    // real bytes. That blinds the minimal-encoding gate AND makes
    // `(2 << 8) | 5` through an alias FALSE-abort on an OP_OR length mismatch
    // the chain never sees — the interpreter rejecting a spend the chain
    // accepts. Go, Python and Ruby already carry the entry across an alias.
    const allocator = std.testing.allocator;

    const H = struct {
        fn run(a: std.mem.Allocator, body: []ANFBinding) !ANFValue {
            var props = [_]ANFProperty{
                .{ .name = "result", .type_name = "int", .readonly = false },
            };
            var methods = [_]ANFMethod{
                .{ .name = "run", .params = &.{}, .body = body, .is_public = true },
            };
            const anf = ANFProgram{ .contract_name = "AliasBytes", .properties = &props, .methods = &methods };
            var cs = std.StringHashMap(ANFValue).init(a);
            defer cs.deinit();
            try cs.put("result", .{ .int = 0 });
            var args = std.StringHashMap(ANFValue).init(a);
            defer args.deinit();
            var ns = try computeNewState(a, &anf, "run", cs, args, &.{});
            defer ns.deinit();
            return ns.get("result").?;
        }
    };

    // CONTROL — `(2 << 8) | 5 == 5` through a named-local alias. OP_OR takes
    // non-minimal bytes and only requires equal length; rejecting this is WRONG
    // (pinned by conformance/fuzz-regressions/entries/
    // 2026-07-14-chained-shift-or-nonminimal).
    {
        var body = [_]ANFBinding{
            .{ .name = "two", .value = .{ .load_const = .{ .value = .{ .int = 2 } } } },
            .{ .name = "eight", .value = .{ .load_const = .{ .value = .{ .int = 8 } } } },
            .{ .name = "sh", .value = .{ .bin_op = .{ .op = "<<", .left = "two", .right = "eight", .result_type = "int" } } },
            .{ .name = "s", .value = .{ .load_const = .{ .value = .{ .bytes = "@ref:sh" } } } },
            .{ .name = "five", .value = .{ .load_const = .{ .value = .{ .int = 5 } } } },
            .{ .name = "orr", .value = .{ .bin_op = .{ .op = "|", .left = "s", .right = "five", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "orr" } } },
        };
        const v = try H.run(allocator, &body);
        try std.testing.expectEqual(@as(i64, 5), v.int);
    }
}

// ---------------------------------------------------------------------------
// F-134: the math builtins match the compiled script.
//
// The expected column was established by EXECUTING the TS compiler's script
// for each builtin in @bsv/sdk's Spend (fold ON and OFF, identical): OP_DIV /
// OP_MOD truncate toward zero; a zero divisor aborts; `pow` aborts outside
// 0 <= exp <= 32 (OP_WITHIN guard); `sqrt` aborts on n < 0 (its n < 2^495
// guard is out of i64 reach). `null` means the script fails, so the
// interpreter must return its abort error instead of inventing a value.
//
// Proves: for each listed input the interpreter returns the script's value or
// aborts where the script aborts. Does not prove: agreement outside the
// table, or anything about the script itself (it is the oracle here). The
// native builtins.zig mocks were already script-faithful for these inputs.
// ---------------------------------------------------------------------------

test "F-134 math builtins match the compiled script" {
    const V = struct { func: []const u8, args: []const i64, want: ?i64 };
    const vectors = [_]V{
        .{ .func = "divmod", .args = &.{ -7, 2 }, .want = -3 },
        .{ .func = "divmod", .args = &.{ 7, -2 }, .want = -3 },
        .{ .func = "divmod", .args = &.{ 1, 0 }, .want = null },
        .{ .func = "mulDiv", .args = &.{ -7, 1, 2 }, .want = -3 },
        .{ .func = "mulDiv", .args = &.{ 1, 1, 0 }, .want = null },
        .{ .func = "percentOf", .args = &.{ -1, 5000 }, .want = 0 },
        .{ .func = "percentOf", .args = &.{ -15000, 1 }, .want = -1 },
        .{ .func = "pow", .args = &.{ 2, -1 }, .want = null },
        .{ .func = "pow", .args = &.{ 2, 0 }, .want = 1 },
        .{ .func = "pow", .args = &.{ -2, 3 }, .want = -8 },
        .{ .func = "pow", .args = &.{ 2, 32 }, .want = 4294967296 },
        .{ .func = "pow", .args = &.{ 2, 33 }, .want = null },
        .{ .func = "pow", .args = &.{ 1, 40 }, .want = null },
        .{ .func = "sqrt", .args = &.{-1}, .want = null },
        .{ .func = "sqrt", .args = &.{0}, .want = 0 },
        .{ .func = "sqrt", .args = &.{8}, .want = 2 },
        .{ .func = "safediv", .args = &.{ -7, 2 }, .want = -3 },
        .{ .func = "safediv", .args = &.{ 1, 0 }, .want = null },
        .{ .func = "safemod", .args = &.{ -7, 2 }, .want = -1 },
        .{ .func = "safemod", .args = &.{ 7, -2 }, .want = 1 },
        .{ .func = "safemod", .args = &.{ 1, 0 }, .want = null },
    };
    const names = [_][]const u8{ "a", "b", "c" };
    for (vectors) |v| {
        var body: [5]ANFBinding = undefined;
        for (v.args, 0..) |arg, i| {
            body[i] = .{ .name = names[i], .value = .{ .load_const = .{ .value = .{ .int = arg } } } };
        }
        const n = v.args.len;
        body[n] = .{ .name = "r", .value = .{ .call = .{ .func = v.func, .args = names[0..n] } } };
        body[n + 1] = .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "r" } } };
        const got = runAliasBody(std.testing.allocator, body[0 .. n + 2]);
        if (v.want) |w| {
            std.testing.expectEqual(w, try got) catch |e| {
                std.debug.print("F-134: {s}{any} diverges from the script\n", .{ v.func, v.args });
                return e;
            };
        } else {
            std.testing.expectError(error.ScriptNumberError, got) catch |e| {
                std.debug.print("F-134: {s}{any} script aborts, interpreter did not\n", .{ v.func, v.args });
                return e;
            };
        }
    }
}

// ---------------------------------------------------------------------------
// F-0639: caller-supplied extreme operands are refused, not a panic.
//
// `safediv(minInt(i64), -1)` and `divmod(minInt(i64), -1)` are 2^63 on chain,
// outside i64: `evalCall`'s `@divTrunc` panicked (Debug, ReleaseSafe) or
// wrapped (ReleaseFast). `left`/`right`/`split`/`substr` with a length near
// 2^62 overflowed `length * 2` in `splitBuiltinAborts` (a panic, or in
// ReleaseFast a wrap to "in range" and an out-of-bounds slice); on chain those
// OP_SPLITs abort. `safemod(minInt, -1)` is 0 on chain and must stay 0; it
// used to reach a bare `@rem(minInt, -1)`, which traps (SIGFPE) on x86_64.
//
// Proves: computeNewState returns error.ScriptNumberError for each refused
// vector and the on-chain value for safemod. Does not prove: ReleaseFast
// behaviour (the suite runs Debug), or any other builtin's extremes.
// ---------------------------------------------------------------------------

test "F-0639: extreme operands are refused through ScriptNumberError, not a panic" {
    const min = std.math.minInt(i64);
    const big: i64 = 1 << 62;
    const V = struct { func: []const u8, data: ?[]const u8, args: []const i64, want: ?i64 };
    const vectors = [_]V{
        .{ .func = "safediv", .data = null, .args = &.{ min, -1 }, .want = null },
        .{ .func = "divmod", .data = null, .args = &.{ min, -1 }, .want = null },
        .{ .func = "safemod", .data = null, .args = &.{ min, -1 }, .want = 0 },
        .{ .func = "left", .data = "aabb", .args = &.{big}, .want = null },
        .{ .func = "right", .data = "aabb", .args = &.{big}, .want = null },
        .{ .func = "split", .data = "aabb", .args = &.{big}, .want = null },
        .{ .func = "substr", .data = "aabb", .args = &.{ 1, big }, .want = null },
        .{ .func = "substr", .data = "aabb", .args = &.{ big, 1 }, .want = null },
        .{ .func = "substr", .data = "aabb", .args = &.{ std.math.maxInt(i64), std.math.maxInt(i64) }, .want = null },
    };
    const names = [_][]const u8{ "a", "b", "c" };
    for (vectors) |v| {
        var body: [6]ANFBinding = undefined;
        var n: usize = 0;
        if (v.data) |d| {
            body[n] = .{ .name = names[n], .value = .{ .load_const = .{ .value = .{ .bytes = d } } } };
            n += 1;
        }
        for (v.args) |arg| {
            body[n] = .{ .name = names[n], .value = .{ .load_const = .{ .value = .{ .int = arg } } } };
            n += 1;
        }
        body[n] = .{ .name = "r", .value = .{ .call = .{ .func = v.func, .args = names[0..n] } } };
        body[n + 1] = .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "r" } } };
        const got = runAliasBody(std.testing.allocator, body[0 .. n + 2]);
        if (v.want) |w| {
            std.testing.expectEqual(w, try got) catch |e| {
                std.debug.print("F-0639: {s}{any} diverges from the script\n", .{ v.func, v.args });
                return e;
            };
        } else {
            std.testing.expectError(error.ScriptNumberError, got) catch |e| {
                std.debug.print("F-0639: {s}{any} was not refused\n", .{ v.func, v.args });
                return e;
            };
        }
    }
}

// ---------------------------------------------------------------------------
// N-102: binary `/` and `%` refuse a zero divisor and truncate toward zero.
//
// OP_DIV / OP_MOD abort the script on a zero divisor, so there is no
// post-state; the interpreter used to return 0. `minInt(i64) / -1` (2^63) is
// outside i64 and is refused too; `minInt(i64) % -1` is 0 on chain.
//
// Proves: evalBinOp-through-computeNewState refuses the zero divisor and the
// i64 overflow, and truncates toward zero (-7/2 = -3, -7%2 = -1). Does not
// prove: agreement with an executed script (the expected values are the
// OP_DIV/OP_MOD semantics, not an execution).
// ---------------------------------------------------------------------------

test "N-102 binary / and % refuse a zero divisor and truncate toward zero" {
    const V = struct { op: []const u8, a: i64, b: i64, want: ?i64 };
    const vectors = [_]V{
        .{ .op = "/", .a = -7, .b = 2, .want = -3 },
        .{ .op = "%", .a = -7, .b = 2, .want = -1 },
        .{ .op = "/", .a = 7, .b = -2, .want = -3 },
        .{ .op = "%", .a = 7, .b = -2, .want = 1 },
        .{ .op = "/", .a = 7, .b = 0, .want = null },
        .{ .op = "%", .a = 7, .b = 0, .want = null },
        .{ .op = "/", .a = std.math.minInt(i64), .b = -1, .want = null },
        .{ .op = "%", .a = std.math.minInt(i64), .b = -1, .want = 0 },
    };
    for (vectors) |v| {
        var body = [_]ANFBinding{
            .{ .name = "a", .value = .{ .load_const = .{ .value = .{ .int = v.a } } } },
            .{ .name = "b", .value = .{ .load_const = .{ .value = .{ .int = v.b } } } },
            .{ .name = "r", .value = .{ .bin_op = .{ .op = v.op, .left = "a", .right = "b", .result_type = "int" } } },
            .{ .name = "u", .value = .{ .update_prop = .{ .name = "result", .value = "r" } } },
        };
        const got = runAliasBody(std.testing.allocator, &body);
        if (v.want) |w| {
            try std.testing.expectEqual(w, try got);
        } else {
            try std.testing.expectError(error.ScriptNumberError, got);
        }
    }
}

// OP_EQUAL compares bytes. This compared hex text, so a caller's upper-case
// argument took the wrong branch and strict mode accepted `assert(a !== b)` for
// equal bytes. The same case runs through every SDK driver and the compiled
// script as conformance/anf-interpreter/inputs/bytestring-eq-case.json.
test "F-0626: ByteString equality ignores hex case" {
    const a = std.testing.allocator;
    const V = struct { l: []const u8, r: []const u8, eq: bool };
    for ([_]V{
        .{ .l = "aabb", .r = "AABB", .eq = true },
        .{ .l = "aabb", .r = "AABC", .eq = false },
        .{ .l = "aabb", .r = "AABB00", .eq = false },
        .{ .l = "", .r = "", .eq = true },
    }) |v| {
        const l: ANFValue = .{ .bytes = v.l };
        const r: ANFValue = .{ .bytes = v.r };
        try std.testing.expectEqual(v.eq, (try evalBytesBinOp(a, "===", l, r)).boolean);
        try std.testing.expectEqual(!v.eq, (try evalBytesBinOp(a, "!==", l, r)).boolean);
    }
}

// F-0199: the raw byte-op helpers against the shared table of native integer
// operators (derived on @bsv/sdk Spend, cross-checked on go-sdk). Proves every
// single byte-op row whose operands fit i64.
test "F-0199: byte-op helpers match the shared script table" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Row = struct { rpn: []const []const u8, bytes: []const u8, num: ?[]const u8 = null };
    const Table = struct { _doc: []const u8, rows: []const Row };
    const table = try std.json.parseFromSliceLeaky(Table, a, @embedFile("fixtures/f0199-native-operators-onchain.json"), .{});

    var checked: usize = 0;
    for (table.rows) |row| {
        const op = row.rpn[row.rpn.len - 1];
        const unary = std.mem.eql(u8, op, "not");
        if (row.rpn.len != @as(usize, if (unary) 2 else 3)) continue;
        const x = std.fmt.parseInt(i64, row.rpn[0], 10) catch continue;
        const y: i64 = if (unary) 0 else std.fmt.parseInt(i64, row.rpn[1], 10) catch continue;
        var xbuf: [9]u8 = undefined;
        var ybuf: [9]u8 = undefined;
        const xb = scriptNumEncode(x, &xbuf);
        const yb = scriptNumEncode(y, &ybuf);
        const got: error{ ScriptNumberError, OutOfMemory }![]u8 = if (unary)
            invertBytes(a, xb)
        else if (std.mem.eql(u8, op, "shl"))
            shiftBytes(a, '<', xb, y)
        else if (std.mem.eql(u8, op, "shr"))
            shiftBytes(a, '>', xb, y)
        else if (std.mem.eql(u8, op, "and"))
            bitwiseBytes(a, '&', xb, yb)
        else if (std.mem.eql(u8, op, "or"))
            bitwiseBytes(a, '|', xb, yb)
        else if (std.mem.eql(u8, op, "xor"))
            bitwiseBytes(a, '^', xb, yb)
        else
            continue;
        if (std.mem.eql(u8, row.bytes, "abort")) {
            try std.testing.expectError(error.ScriptNumberError, got);
        } else {
            const want = try a.alloc(u8, row.bytes.len / 2);
            _ = try std.fmt.hexToBytes(want, row.bytes);
            try std.testing.expectEqualSlices(u8, want, try got);
        }
        checked += 1;
    }
    try std.testing.expect(checked > 80);
}
