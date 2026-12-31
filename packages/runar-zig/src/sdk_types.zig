const std = @import("std");

// ---------------------------------------------------------------------------
// SDK types for deploying and interacting with compiled Runar contracts on BSV
// ---------------------------------------------------------------------------

/// UTXO represents an unspent transaction output.
pub const UTXO = struct {
    txid: []const u8, // 64-char hex txid
    output_index: i32,
    satoshis: i64,
    script: []const u8, // hex-encoded locking script

    pub fn clone(self: UTXO, allocator: std.mem.Allocator) !UTXO {
        return .{
            .txid = try allocator.dupe(u8, self.txid),
            .output_index = self.output_index,
            .satoshis = self.satoshis,
            .script = try allocator.dupe(u8, self.script),
        };
    }

    pub fn deinit(self: *UTXO, allocator: std.mem.Allocator) void {
        allocator.free(self.txid);
        allocator.free(self.script);
        self.* = .{ .txid = &.{}, .output_index = 0, .satoshis = 0, .script = &.{} };
    }
};

/// TransactionData represents a parsed Bitcoin transaction.
///
/// Ownership (F-0644): `deinit` frees `txid`, `raw`, the `inputs` / `outputs`
/// slices AND every per-entry string (`inputs[i].txid`, `inputs[i].script`,
/// `outputs[i].script`). A Provider's `getTransaction` must therefore return
/// every one of those strings allocated with the allocator it was given
/// (empty strings excepted: `deinit` skips zero-length ones), never a literal
/// or a borrowed slice.
pub const TransactionData = struct {
    txid: []const u8,
    version: i32 = 1,
    inputs: []TxInput = &.{},
    outputs: []TxOutput = &.{},
    locktime: u32 = 0,
    raw: []const u8 = &.{},

    pub fn deinit(self: *TransactionData, allocator: std.mem.Allocator) void {
        if (self.txid.len > 0) allocator.free(self.txid);
        // F-0644: these loops used to do nothing, so every per-entry string
        // getTransaction allocated leaked unless the caller freed it by hand.
        for (self.inputs) |inp| {
            if (inp.txid.len > 0) allocator.free(inp.txid);
            if (inp.script.len > 0) allocator.free(inp.script);
        }
        if (self.inputs.len > 0) allocator.free(self.inputs);
        for (self.outputs) |outp| {
            if (outp.script.len > 0) allocator.free(outp.script);
        }
        if (self.outputs.len > 0) allocator.free(self.outputs);
        if (self.raw.len > 0) allocator.free(self.raw);
        self.* = .{ .txid = &.{} };
    }
};

/// TxInput represents a transaction input.
pub const TxInput = struct {
    txid: []const u8 = &.{},
    output_index: i32 = 0,
    script: []const u8 = &.{},
    sequence: u32 = 0xffffffff,
};

/// TxOutput represents a transaction output.
pub const TxOutput = struct {
    satoshis: i64 = 0,
    script: []const u8 = &.{}, // hex-encoded locking script
};

/// DeployOptions specifies options for deploying a contract.
pub const DeployOptions = struct {
    satoshis: i64,
    change_address: ?[]const u8 = null,
    /// The signer whose coins fund the deploy (issue #134). The SDK looks up the
    /// funding UTXOs at this signer's address and signs those inputs with it.
    /// `change_address` is then required: the SDK does not guess who gets the
    /// change (F-0072). Defaults to the connected signer.
    funding_signer: ?@import("sdk_signer.zig").Signer = null,
    /// Builtins the caller accepts despite the compiler not claiming they are
    /// sound (R-062). Required — naming each one — when the artifact declares
    /// `unsound_primitives`; ignored otherwise.
    acknowledge_unsound: []const []const u8 = &.{},
};

/// CallOptions specifies options for calling a contract method.
pub const CallOptions = struct {
    satoshis: i64 = 0,
    change_address: ?[]const u8 = null,
    /// Override the public key (hex) whose hash160 is the covenant's `_changePKH`
    /// (stateful methods). Defaults to the signer's public key, or with
    /// `funding_signer` to the key hash of `change_address`. When
    /// `change_address` is set it must be the P2PKH address of this key (N-426).
    change_pub_key: ?[]const u8 = null,
    new_state: ?[]const StateValue = null,
    /// Multiple continuation outputs for multi-output methods (e.g.
    /// `transfer` on a fungible token where the contract emits one output
    /// for the receiver and one residual change output, both back into
    /// the same locking-script template with different state). Each
    /// `OutputSpec` is `{ satoshis, state: [positional StateValue] }` —
    /// the SDK builds one continuation output per entry, replacing the
    /// single-continuation path that `new_state` drives. Mutually
    /// exclusive with `new_state`; when both are set, `outputs` wins.
    outputs: ?[]const OutputSpec = null,
    /// Optional explicit override for data outputs emitted via
    /// `this.addDataOutput(...)` in the method body. When null, the SDK
    /// resolves data outputs automatically by running the ANF interpreter.
    /// Scripts must be hex-encoded.
    data_outputs: ?[]const ContractOutput = null,
    /// Terminal outputs for methods that fully spend the contract UTXO
    /// (no continuation). When set, the transaction is built with the
    /// contract UTXO as the only signed input (plus optional
    /// `funding_utxos` as P2PKH funding inputs); outputs are exactly
    /// `terminal_outputs` with no automatic state continuation and no
    /// change. The fee comes from the contract balance + any funding
    /// UTXOs. After a terminal call the contract is fully spent
    /// (`current_utxo` becomes null). Scripts in each entry are
    /// hex-encoded — the `TerminalOutput` resolver in generated wrapper
    /// code converts user-supplied addresses into P2PKH scripts before
    /// passing them here.
    terminal_outputs: ?[]const ContractOutput = null,
    /// Additional P2PKH funding UTXOs to include as inputs for terminal
    /// method calls. Used when the contract balance is insufficient for
    /// `terminal_outputs` + fee. Ignored unless `terminal_outputs` is
    /// non-null. Each UTXO is signed with the configured signer's key.
    funding_utxos: ?[]const UTXO = null,
    /// A single plain P2PKH UTXO added to a terminal call tx purely to pay the
    /// miner fee (issue #118). A true terminal method pays out the full contract
    /// balance, so fee would be 0 and ARC rejects; the covenant asserts its exact
    /// output set, so no change output can absorb a fee. The fee input is added
    /// BEFORE the OP_PUSH_TX preimage is computed (so hashPrevouts covers it) and
    /// is consumed entirely as fee — no change output is created. Signed with
    /// `funding_signer ?? signer` (composes with #134). Merges into the same
    /// terminal P2PKH funding-input path as `funding_utxos`; the covenant's
    /// output assertions are untouched.
    fee_utxo: ?UTXO = null,
    /// F-0071: a call with `terminal_outputs` has no change output, so all input
    /// value above the outputs is miner fee. The call fails with
    /// `error.TerminalFeeTooHigh` when that fee is above max(50,000 sats, 10 *
    /// the fee estimate at the provider's rate, or at 100 sat/KB if that is
    /// higher). Set this to pay such a fee on purpose.
    allow_high_fee: bool = false,
    /// Additional contract UTXOs to include as inputs (e.g. `merge` on a
    /// fungible token spends two contract UTXOs into one). Each entry is
    /// unlocked with the same method + arg shape as the primary call;
    /// `Sig` params are auto-signed per input (same as the primary
    /// unlocking script). Mirrors Go's `AdditionalContractInputs`.
    additional_contract_inputs: ?[]const UTXO = null,
    /// Per-input arg overrides for `additional_contract_inputs`. Slot `i`
    /// applies to additional input `i`. nil entries inside a slot mean
    /// "auto-resolve" (same as the primary unlocking — Sig auto-signs,
    /// `_allPrevouts` auto-fills). Use this when a multi-input call
    /// passes different per-input args (e.g. each additional input has
    /// its own `otherBalance` value). Mirrors Go's
    /// `AdditionalContractInputArgs`.
    additional_contract_input_args: ?[]const []const StateValue = null,
    /// Override the call tx's nLockTime field. `null` → SDK uses 0 (legacy
    /// behavior, preserves existing contracts). Set for contracts that assert
    /// `extractLocktime(preimage) >= deadline` (e.g. auction close/claim).
    /// Threaded through every call-tx build site (stateless, stateful,
    /// rebuild, terminal).
    locktime: ?u32 = null,
    /// Override the nSequence written onto EVERY input of the call tx (issue
    /// #131). Zero-config: when `locktime` is set and non-zero, sequence defaults
    /// to 0xfffffffe (non-final, so consensus actually enforces nLockTime);
    /// otherwise it stays 0xffffffff (final, legacy). Set explicitly only for RBF
    /// or custom relative-locktime scenarios. Threaded through the non-terminal
    /// and terminal call-tx build sites.
    sequence: ?u32 = null,
    /// The signer whose coins fund the call (issue #134). The SDK looks up the
    /// funding UTXOs at this signer's address and signs those inputs (and
    /// `fee_utxo`) with it. `change_address` is then required, unless
    /// `terminal_outputs` is set: that call has no change output (F-0072). The
    /// covenant of a stateful method pays the change to that address too, so
    /// `change_pub_key` is not needed. The method's own `Sig` args are still
    /// signed by the connected signer. Defaults to the connected signer.
    funding_signer: ?@import("sdk_signer.zig").Signer = null,
    /// Cap the number of P2PKH funding inputs added to a non-terminal call tx
    /// (issue #133). Funding is chosen by smallest-sufficient, largest-first
    /// selection (the same selectUtxos strategy deploy uses). If covering the
    /// outputs + fee would need more than this many inputs, the call fails
    /// (InsufficientFunds) rather than silently sweeping the wallet. null → no
    /// cap.
    max_funding_inputs: ?usize = null,
};

/// OutputSpec describes one continuation output for a multi-output method.
/// `state` is the positional state slice for the continuation, encoded the
/// same way as `CallOptions.new_state`.
pub const OutputSpec = struct {
    satoshis: i64,
    state: []const StateValue,
};

/// ContractOutput describes one contract continuation output.
pub const ContractOutput = struct {
    script: []const u8,
    satoshis: i64,
};

/// TerminalOutput is the user-facing record for a single output in a
/// terminal method call. Either `address` (resolved to P2PKH) or
/// `script_hex` (raw locking script) must be set. Generated wrapper code
/// converts these into `ContractOutput` before passing them to
/// `CallOptions.terminal_outputs`.
pub const TerminalOutput = struct {
    satoshis: i64,
    address: ?[]const u8 = null,
    script_hex: ?[]const u8 = null,
};

// ---------------------------------------------------------------------------
// Artifact types (compiled contract output)
// ---------------------------------------------------------------------------

/// RunarArtifact is the compiled output of a Runar compiler.
/// One `pqPubKeyParams` entry (PQ-F1): `index` is the param's position in
/// abi.constructor.params, `scheme` the verifier builtin, `length` the exact
/// public-key byte length it needs.
pub const PqPubKeyParam = struct { index: usize, name: []const u8, scheme: []const u8, length: usize };

/// One `scriptCodeParams` entry (F-0204): which part of the locking script a Sig
/// or SigHashPreimage param is checked against. `separator` is the position in
/// `code_separator_indices` of the last OP_CODESEPARATOR executed before the
/// check, -1 = none (the whole script), -2 = more than one part (no single
/// digest covers the param).
pub const ScriptCodeParam = struct { method: []const u8, param: []const u8, separator: i32 };

/// One `scriptCodePaths` entry (F-0204): Sig params that one path through `method`
/// checks together. No `params`: not known.
pub const ScriptCodePath = struct { method: []const u8, params: []const []const u8 };

/// Lean 4 proof certificate attached by `runarVerify` / `--verify-lean`.
pub const LeanCertificate = struct {
    theorem: []const u8 = &.{},
    deployment: []const u8 = &.{},
    fold: []const u8 = &.{},
    compiler_axioms: i64 = 0,
    native_decide_in_tcb: bool = false,
    script_sha256: ?[]const u8 = null,

    pub fn deinit(self: *LeanCertificate, allocator: std.mem.Allocator) void {
        if (self.theorem.len > 0) allocator.free(self.theorem);
        if (self.deployment.len > 0) allocator.free(self.deployment);
        if (self.fold.len > 0) allocator.free(self.fold);
        if (self.script_sha256) |sha| allocator.free(sha);
        self.* = .{};
    }
};

pub const RunarArtifact = struct {
    allocator: std.mem.Allocator,
    version: []const u8 = &.{},
    compiler_version: []const u8 = &.{},
    contract_name: []const u8 = &.{},
    // Base class the source contract extends. Authoritative stateful signal
    // for the issue-#42/#44 terminal sighash subscript trim: a
    // StatefulSmartContract with zero mutable fields still needs the trim even
    // though state_fields is empty. Empty for older artifacts.
    parent_class: []const u8 = &.{},
    abi: ABI = .{},
    script: []const u8 = &.{},
    asm_text: []const u8 = &.{},
    state_fields: []StateField = &.{},
    constructor_slots: []ConstructorSlot = &.{},
    code_sep_index_slots: []CodeSepIndexSlot = &.{},
    /// N-051 -- `verify_code_part_len` length fields whose value is only known
    /// at deploy time. The SDK writes the deployed code-part length into each.
    code_part_len_slots: []CodePartLenSlot = &.{},
    build_timestamp: []const u8 = &.{},
    code_separator_index: ?i32 = null,
    code_separator_indices: []i32 = &.{},
    anf_json: ?[]const u8 = null, // raw JSON of the ANF IR (for SDK auto-state computation)
    /// Builtins this script reaches that the compiler does not claim are sound
    /// (R-062). Empty for every ordinary contract; see sdk_errors.zig.
    unsound_primitives: [][]const u8 = &.{},
    /// PQ-F1: constructor params passed directly as a post-quantum verifier's
    /// public key, with the exact byte length each needs. Null when the
    /// artifact predates the field (the SDK then walks `anf_json` instead).
    pq_pub_key_params: ?[]PqPubKeyParam = null,
    /// F-0204: the script part each Sig / SigHashPreimage param covers. Null when
    /// the artifact predates the field (`call` and `prepareCall` then infer it
    /// as before).
    script_code_params: ?[]ScriptCodeParam = null,
    /// F-0204: for a method whose Sig params cover different parts, the Sig
    /// params that one path checks together.
    script_code_paths: ?[]ScriptCodePath = null,
    lean_certificate: ?LeanCertificate = null,

    pub fn isStateful(self: *const RunarArtifact) bool {
        return self.state_fields.len > 0;
    }

    /// True when the contract extends StatefulSmartContract (from
    /// `parent_class`), independent of whether it has mutable state fields.
    /// Gates the issue-#42/#44 terminal sighash subscript trim. Falls back to
    /// `isStateful()` for older artifacts that predate the parentClass field.
    pub fn parentStateful(self: *const RunarArtifact) bool {
        if (self.parent_class.len > 0) {
            return std.mem.eql(u8, self.parent_class, "StatefulSmartContract");
        }
        return self.isStateful();
    }

    pub fn deinit(self: *RunarArtifact) void {
        const a = self.allocator;
        if (self.version.len > 0) a.free(self.version);
        if (self.compiler_version.len > 0) a.free(self.compiler_version);
        if (self.contract_name.len > 0) a.free(self.contract_name);
        if (self.parent_class.len > 0) a.free(self.parent_class);
        if (self.script.len > 0) a.free(self.script);
        if (self.asm_text.len > 0) a.free(self.asm_text);
        if (self.build_timestamp.len > 0) a.free(self.build_timestamp);
        self.abi.deinit(a);
        for (self.state_fields) |*sf| sf.deinit(a);
        if (self.state_fields.len > 0) a.free(self.state_fields);
        if (self.constructor_slots.len > 0) a.free(self.constructor_slots);
        if (self.code_sep_index_slots.len > 0) a.free(self.code_sep_index_slots);
        if (self.code_part_len_slots.len > 0) a.free(self.code_part_len_slots);
        if (self.code_separator_indices.len > 0) a.free(self.code_separator_indices);
        if (self.anf_json) |aj| a.free(aj);
        // R-062: the marker's names are duped out of the parsed JSON.
        for (self.unsound_primitives) |name| a.free(name);
        if (self.unsound_primitives.len > 0) a.free(self.unsound_primitives);
        if (self.pq_pub_key_params) |pq| {
            for (pq) |e| {
                a.free(e.name);
                a.free(e.scheme);
            }
            a.free(pq);
        }
        if (self.script_code_params) |params| {
            for (params) |e| {
                a.free(e.method);
                a.free(e.param);
            }
            a.free(params);
        }
        if (self.script_code_paths) |paths| {
            for (paths) |e| {
                a.free(e.method);
                for (e.params) |p| a.free(p);
                a.free(e.params);
            }
            a.free(paths);
        }
        if (self.lean_certificate) |*lc| lc.deinit(a);
        self.* = .{ .allocator = a };
    }

    /// Parse a RunarArtifact from JSON text.
    pub fn fromJson(allocator: std.mem.Allocator, json_text: []const u8) !RunarArtifact {
        var artifact = RunarArtifact{ .allocator = allocator };
        errdefer artifact.deinit();

        var parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_text, .{});
        defer parsed.deinit();

        // F-0643: a non-object root was an illegal union access (UB in
        // ReleaseFast) instead of an error.
        if (parsed.value != .object) return error.InvalidArtifact;
        const root = parsed.value.object;

        if (root.get("contractName")) |v| {
            if (v == .string) artifact.contract_name = try allocator.dupe(u8, v.string);
        }
        if (root.get("parentClass")) |v| {
            if (v == .string) artifact.parent_class = try allocator.dupe(u8, v.string);
        }
        if (root.get("version")) |v| {
            if (v == .string) artifact.version = try allocator.dupe(u8, v.string);
        }
        if (root.get("compilerVersion")) |v| {
            if (v == .string) artifact.compiler_version = try allocator.dupe(u8, v.string);
        }
        if (root.get("script")) |v| {
            if (v == .string) artifact.script = try allocator.dupe(u8, v.string);
        }
        if (root.get("asm")) |v| {
            if (v == .string) artifact.asm_text = try allocator.dupe(u8, v.string);
        }
        if (root.get("buildTimestamp")) |v| {
            if (v == .string) artifact.build_timestamp = try allocator.dupe(u8, v.string);
        }
        if (root.get("codeSeparatorIndex")) |v| {
            if (v == .integer) artifact.code_separator_index = try artifactInt(i32, v);
        }
        if (root.get("codeSeparatorIndices")) |v| {
            if (v == .array) {
                const items = v.array.items;
                var indices = try allocator.alloc(i32, items.len);
                errdefer allocator.free(indices);
                for (items, 0..) |item, i| {
                    // F-0643: a non-integer entry used to become index 0.
                    indices[i] = try artifactInt(i32, item);
                }
                artifact.code_separator_indices = indices;
            }
        }

        // Parse ABI
        if (root.get("abi")) |abi_val| {
            if (abi_val == .object) {
                artifact.abi = try ABI.fromJsonValue(allocator, abi_val.object);
            }
        }

        // Parse stateFields
        if (root.get("stateFields")) |sf_val| {
            if (sf_val == .array) {
                const items = sf_val.array.items;
                var fields = try allocator.alloc(StateField, items.len);
                var parsed_fields: usize = 0;
                // A refused field (see StateField.fromJsonValue) aborts the
                // loop before `artifact.state_fields` is assigned, so the
                // artifact-level errdefer cannot reach what we built here.
                errdefer {
                    for (fields[0..parsed_fields]) |*sf| sf.deinit(allocator);
                    allocator.free(fields);
                }
                for (items) |item| {
                    if (item != .object) return error.InvalidArtifact; // F-0643
                    fields[parsed_fields] = try StateField.fromJsonValue(allocator, item.object);
                    parsed_fields += 1;
                }
                artifact.state_fields = fields;
            }
        }

        // R-062: the unsound-primitive marker. Absent on every ordinary artifact.
        if (root.get("unsoundPrimitives")) |up_val| {
            if (up_val == .array) {
                const items = up_val.array.items;
                var names = try allocator.alloc([]const u8, items.len);
                var n: usize = 0;
                errdefer {
                    for (names[0..n]) |name| allocator.free(name);
                    allocator.free(names);
                }
                for (items) |item| {
                    // F-0643: a non-string entry used to be dropped, which
                    // removed it from the R-062 acknowledgement gate and left
                    // `deinit` freeing a slice shorter than the allocation.
                    if (item != .string) return error.InvalidArtifact;
                    names[n] = try allocator.dupe(u8, item.string);
                    n += 1;
                }
                artifact.unsound_primitives = names;
            }
        }

        // PQ-F1: post-quantum public-key constructor params.
        if (root.get("pqPubKeyParams")) |pq_val| {
            if (pq_val == .array) {
                const items = pq_val.array.items;
                var entries = try allocator.alloc(PqPubKeyParam, items.len);
                var n: usize = 0;
                errdefer {
                    for (entries[0..n]) |e| {
                        allocator.free(e.name);
                        allocator.free(e.scheme);
                    }
                    allocator.free(entries);
                }
                for (items) |item| {
                    if (item != .object) return error.InvalidArtifact;
                    const idx = item.object.get("index") orelse return error.InvalidArtifact;
                    const nm = item.object.get("name") orelse return error.InvalidArtifact;
                    const sc = item.object.get("scheme") orelse return error.InvalidArtifact;
                    const ln = item.object.get("length") orelse return error.InvalidArtifact;
                    if (idx != .integer or nm != .string or sc != .string or ln != .integer) return error.InvalidArtifact;
                    if (idx.integer < 0 or ln.integer < 0) return error.InvalidArtifact;
                    const name = try allocator.dupe(u8, nm.string);
                    errdefer allocator.free(name);
                    entries[n] = .{
                        .index = @intCast(idx.integer),
                        .name = name,
                        .scheme = try allocator.dupe(u8, sc.string),
                        .length = @intCast(ln.integer),
                    };
                    n += 1;
                }
                artifact.pq_pub_key_params = entries;
            }
        }

        // F-0204: the script part each Sig / SigHashPreimage param covers.
        if (root.get("scriptCodeParams")) |sc_val| {
            if (sc_val == .array) {
                const items = sc_val.array.items;
                var entries = try allocator.alloc(ScriptCodeParam, items.len);
                var n: usize = 0;
                errdefer {
                    for (entries[0..n]) |e| {
                        allocator.free(e.method);
                        allocator.free(e.param);
                    }
                    allocator.free(entries);
                }
                for (items) |item| {
                    if (item != .object) return error.InvalidArtifact;
                    const mt = item.object.get("method") orelse return error.InvalidArtifact;
                    const pr = item.object.get("param") orelse return error.InvalidArtifact;
                    const sp = item.object.get("separator") orelse return error.InvalidArtifact;
                    if (mt != .string or pr != .string or sp != .integer) return error.InvalidArtifact;
                    const separator = std.math.cast(i32, sp.integer) orelse return error.InvalidArtifact;
                    const method = try allocator.dupe(u8, mt.string);
                    errdefer allocator.free(method);
                    entries[n] = .{
                        .method = method,
                        .param = try allocator.dupe(u8, pr.string),
                        .separator = separator,
                    };
                    n += 1;
                }
                artifact.script_code_params = entries;
            }
        }

        // F-0204: which Sig params one path checks together.
        if (root.get("scriptCodePaths")) |sp_val| {
            if (sp_val == .array) {
                const items = sp_val.array.items;
                var entries = try allocator.alloc(ScriptCodePath, items.len);
                var n: usize = 0;
                errdefer {
                    for (entries[0..n]) |e| {
                        allocator.free(e.method);
                        for (e.params) |p| allocator.free(p);
                        allocator.free(e.params);
                    }
                    allocator.free(entries);
                }
                for (items) |item| {
                    if (item != .object) return error.InvalidArtifact;
                    const mt = item.object.get("method") orelse return error.InvalidArtifact;
                    const ps = item.object.get("params") orelse return error.InvalidArtifact;
                    if (mt != .string or ps != .array) return error.InvalidArtifact;
                    const method = try allocator.dupe(u8, mt.string);
                    errdefer allocator.free(method);
                    const names = try allocator.alloc([]const u8, ps.array.items.len);
                    var k: usize = 0;
                    errdefer {
                        for (names[0..k]) |p| allocator.free(p);
                        allocator.free(names);
                    }
                    for (ps.array.items) |p| {
                        if (p != .string) return error.InvalidArtifact;
                        names[k] = try allocator.dupe(u8, p.string);
                        k += 1;
                    }
                    entries[n] = .{ .method = method, .params = names };
                    n += 1;
                }
                artifact.script_code_paths = entries;
            }
        }

        // Store raw ANF JSON for the SDK ANF interpreter
        if (root.get("anf")) |anf_val| {
            if (anf_val == .object) {
                // Re-stringify the ANF object so the interpreter can parse it independently
                // F-0641: a failure here used to be swallowed (`catch null`),
                // leaving no ANF and so silently disabling the SDK's state
                // computation for this artifact.
                artifact.anf_json = try std.json.Stringify.valueAlloc(allocator, anf_val, .{});
            }
        }

        // Parse constructorSlots
        if (root.get("constructorSlots")) |cs_val| {
            if (cs_val == .array) {
                const items = cs_val.array.items;
                var slots = try allocator.alloc(ConstructorSlot, items.len);
                errdefer allocator.free(slots);
                for (items, 0..) |item, i| {
                    // F-0643: `paramIndex` and `byteOffset` are required
                    // (runar-ir-schema ConstructorSlot). A missing one used to
                    // default to 0, splicing param 0 at byte 0; a non-object
                    // entry, a float or an out-of-range value panicked.
                    if (item != .object) return error.InvalidArtifact;
                    const obj = item.object;
                    slots[i] = .{
                        .param_index = try artifactIndex(obj.get("paramIndex")),
                        .byte_offset = try artifactIndex(obj.get("byteOffset")),
                        .fixed_value_byte_length = if (obj.get("fixedValueByteLength")) |fv| try artifactIndex(fv) else null,
                    };
                }
                artifact.constructor_slots = slots;
            }
        }

        // Parse codeSepIndexSlots
        if (root.get("codeSepIndexSlots")) |csis_val| {
            if (csis_val == .array) {
                const items = csis_val.array.items;
                var csis = try allocator.alloc(CodeSepIndexSlot, items.len);
                errdefer allocator.free(csis);
                for (items, 0..) |item, i| {
                    if (item != .object) return error.InvalidArtifact; // F-0643
                    const obj = item.object;
                    csis[i] = .{
                        .byte_offset = try artifactIndex(obj.get("byteOffset")),
                        .code_sep_index = try artifactIndex(obj.get("codeSepIndex")),
                    };
                }
                artifact.code_sep_index_slots = csis;
            }
        }

        // Parse codePartLenSlots (N-051)
        if (root.get("codePartLenSlots")) |cpl_val| {
            if (cpl_val == .array) {
                const items = cpl_val.array.items;
                var cpls = try allocator.alloc(CodePartLenSlot, items.len);
                errdefer allocator.free(cpls);
                for (items, 0..) |item, i| {
                    if (item != .object) return error.InvalidArtifact; // F-0643
                    cpls[i] = .{ .byte_offset = try artifactIndex(item.object.get("byteOffset")) };
                }
                artifact.code_part_len_slots = cpls;
            }
        }

        // Parse leanCertificate
        if (root.get("leanCertificate")) |lc_val| {
            if (lc_val == .object) {
                const obj = lc_val.object;
                var cert = LeanCertificate{};
                errdefer cert.deinit(allocator);
                if (obj.get("theorem")) |v| {
                    if (v == .string) cert.theorem = try allocator.dupe(u8, v.string);
                }
                if (obj.get("deployment")) |v| {
                    if (v == .string) cert.deployment = try allocator.dupe(u8, v.string);
                }
                if (obj.get("fold")) |v| {
                    if (v == .string) cert.fold = try allocator.dupe(u8, v.string);
                }
                if (obj.get("compilerAxioms")) |v| {
                    if (v == .integer) cert.compiler_axioms = v.integer;
                }
                if (obj.get("nativeDecideInTCB")) |v| {
                    if (v == .bool) cert.native_decide_in_tcb = v.bool;
                }
                if (obj.get("scriptSha256")) |v| {
                    if (v == .string) cert.script_sha256 = try allocator.dupe(u8, v.string);
                }
                artifact.lean_certificate = cert;
            }
        }

        return artifact;
    }
};

/// ABI describes the contract's public interface.
pub const ABI = struct {
    constructor: ABIConstructor = .{},
    methods: []ABIMethod = &.{},

    pub fn deinit(self: *ABI, allocator: std.mem.Allocator) void {
        self.constructor.deinit(allocator);
        for (self.methods) |*m| m.deinit(allocator);
        if (self.methods.len > 0) allocator.free(self.methods);
        self.* = .{};
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !ABI {
        var abi = ABI{};
        errdefer abi.deinit(allocator);

        if (obj.get("constructor")) |ctor_val| {
            if (ctor_val == .object) {
                abi.constructor = try ABIConstructor.fromJsonValue(allocator, ctor_val.object);
            }
        }

        if (obj.get("methods")) |methods_val| {
            if (methods_val == .array) {
                const items = methods_val.array.items;
                var methods = try allocator.alloc(ABIMethod, items.len);
                var filled: usize = 0;
                errdefer {
                    for (methods[0..filled]) |*m| m.deinit(allocator);
                    allocator.free(methods);
                }
                for (items) |item| {
                    if (item != .object) return error.InvalidArtifact; // F-0643
                    methods[filled] = try ABIMethod.fromJsonValue(allocator, item.object);
                    filled += 1;
                }
                abi.methods = methods;
            }
        }

        return abi;
    }
};

/// ABIConstructor describes the constructor parameters.
pub const ABIConstructor = struct {
    params: []ABIParam = &.{},

    pub fn deinit(self: *ABIConstructor, allocator: std.mem.Allocator) void {
        for (self.params) |*p| p.deinit(allocator);
        if (self.params.len > 0) allocator.free(self.params);
        self.* = .{};
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !ABIConstructor {
        var ctor = ABIConstructor{};
        if (obj.get("params")) |params_val| {
            if (params_val == .array) ctor.params = try parseAbiParams(allocator, params_val.array.items);
        }
        return ctor;
    }
};

/// ABIMethod describes a contract method.
pub const ABIMethod = struct {
    name: []const u8 = &.{},
    params: []ABIParam = &.{},
    is_public: bool = false,
    is_terminal: ?bool = null,
    /// Unlocking script is prefixed with _codePart (issue #100).
    uses_code_part: ?bool = null,
    /// The BIP-143 sighash type this method's preimage is built under (from a
    /// `@sighash` directive, issue #123), e.g. 0x43 for SINGLE|FORKID. Absent =
    /// default ALL|FORKID (0x41).
    sig_hash_type: ?i64 = null,
    /// F-0901: the method verifies its preimage with the `@bindingVariant all`
    /// construction (`"bindingVariant": "all"`), whose spends need nVersion 2.
    binding_variant_all: bool = false,

    /// Whether a stateful method builds a state continuation. A `_changePKH`
    /// param implies one; N-038: a SIGHASH_SINGLE method continues the
    /// contract WITHOUT change params (BIP-143 SINGLE does not commit the
    /// change output), so for it the ABI's `isTerminal` decides.
    pub fn hasContinuation(self: ABIMethod) bool {
        for (self.params) |p| {
            if (std.mem.eql(u8, p.name, "_changePKH")) return true;
        }
        const st = self.sig_hash_type orelse 0x41;
        return (st & 0x1f) == 0x03 and !(self.is_terminal orelse false);
    }

    pub fn deinit(self: *ABIMethod, allocator: std.mem.Allocator) void {
        if (self.name.len > 0) allocator.free(self.name);
        for (self.params) |*p| p.deinit(allocator);
        if (self.params.len > 0) allocator.free(self.params);
        self.* = .{};
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !ABIMethod {
        var method = ABIMethod{};
        errdefer method.deinit(allocator);

        if (obj.get("name")) |v| {
            if (v == .string) method.name = try allocator.dupe(u8, v.string);
        }
        if (obj.get("isPublic")) |v| {
            if (v == .bool) method.is_public = v.bool;
        }
        if (obj.get("isTerminal")) |v| {
            if (v == .bool) method.is_terminal = v.bool;
        }
        if (obj.get("usesCodePart")) |v| {
            if (v == .bool) method.uses_code_part = v.bool;
        }
        if (obj.get("sigHashType")) |v| {
            if (v == .integer) method.sig_hash_type = v.integer;
        }
        if (obj.get("bindingVariant")) |v| {
            method.binding_variant_all = v == .string and std.mem.eql(u8, v.string, "all");
        }
        if (obj.get("params")) |params_val| {
            if (params_val == .array) method.params = try parseAbiParams(allocator, params_val.array.items);
        }

        return method;
    }
};

/// F-0643: parse an ABI params array. A non-object entry is refused (it was an
/// illegal union access), and the params already parsed are freed when a
/// later one fails (they used to leak).
fn parseAbiParams(allocator: std.mem.Allocator, items: []const std.json.Value) ![]ABIParam {
    var params = try allocator.alloc(ABIParam, items.len);
    var filled: usize = 0;
    errdefer {
        for (params[0..filled]) |*p| p.deinit(allocator);
        allocator.free(params);
    }
    for (items) |item| {
        if (item != .object) return error.InvalidArtifact;
        params[filled] = try ABIParam.fromJsonValue(allocator, item.object);
        filled += 1;
    }
    return params;
}

/// F-0643: a JSON integer that must fit `T`; anything else (absent, float,
/// string, out of range) is error.InvalidArtifact, never a panicking cast.
fn artifactInt(comptime T: type, v: std.json.Value) error{InvalidArtifact}!T {
    if (v != .integer) return error.InvalidArtifact;
    return std.math.cast(T, v.integer) orelse error.InvalidArtifact;
}

/// F-0643: a required, non-negative artifact index or byte offset (i32 field).
fn artifactIndex(v: ?std.json.Value) error{InvalidArtifact}!i32 {
    return try artifactInt(u31, v orelse return error.InvalidArtifact);
}

/// ABIParam describes a single parameter.
/// Intent-intrinsic witness params the compiler auto-injects
/// (`extractPrevOutputScript` -> `_prevOutScript_<i>`, `requireOutputP2PKH` ->
/// `_serialisedOutputs`). Their values come from setPrevOutScript /
/// setSerialisedOutputs.
pub fn isIntentWitnessParam(name: []const u8) bool {
    return std.mem.startsWith(u8, name, "_prevOutScript_") or
        std.mem.eql(u8, name, "_serialisedOutputs");
}

/// True when the SDK supplies this param itself, so it is never part of the
/// caller's args: the intent witnesses always, plus the stateful continuation
/// params (SigHashPreimage, `_changePKH`, `_changeAmount`, `_newAmount`) on
/// stateful contracts. Single source of truth for RunarContract.call's arity
/// check and the typed-wrapper codegen (F-245).
pub fn isSdkSuppliedParam(p: ABIParam, is_stateful: bool) bool {
    if (isIntentWitnessParam(p.name)) return true;
    return is_stateful and (std.mem.eql(u8, p.type_name, "SigHashPreimage") or
        std.mem.eql(u8, p.name, "_changePKH") or
        std.mem.eql(u8, p.name, "_changeAmount") or
        std.mem.eql(u8, p.name, "_newAmount"));
}

pub const ABIParam = struct {
    name: []const u8 = &.{},
    type_name: []const u8 = &.{},

    pub fn deinit(self: *ABIParam, allocator: std.mem.Allocator) void {
        if (self.name.len > 0) allocator.free(self.name);
        if (self.type_name.len > 0) allocator.free(self.type_name);
        self.* = .{};
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !ABIParam {
        var param = ABIParam{};
        errdefer param.deinit(allocator);

        if (obj.get("name")) |v| {
            if (v == .string) param.name = try allocator.dupe(u8, v.string);
        }
        if (obj.get("type")) |v| {
            if (v == .string) param.type_name = try allocator.dupe(u8, v.string);
        }

        return param;
    }
};

/// FixedArrayInfo carries the metadata the SDK needs to flatten nested
/// FixedArray state values into their scalar leaf slots at encode time and
/// regroup them back at decode time. Populated from the `fixedArray` object
/// on a StateField JSON entry when the compiler emits one.
pub const FixedArrayInfo = struct {
    element_type: []const u8 = &.{},
    length: u32 = 0,
    synthetic_names: [][]const u8 = &.{},

    pub fn deinit(self: *FixedArrayInfo, allocator: std.mem.Allocator) void {
        if (self.element_type.len > 0) allocator.free(self.element_type);
        for (self.synthetic_names) |n| allocator.free(n);
        if (self.synthetic_names.len > 0) allocator.free(self.synthetic_names);
        self.* = .{};
    }
};

/// Flatten a (possibly nested) JSON array `initialValue` depth-first into one
/// string literal per leaf, in the same order as `fixedArray.syntheticNames`.
///
/// A leaf shape we cannot render becomes "0" rather than nothing: dropping it
/// would shift every later element into the wrong state slot, which is a worse
/// failure than one wrong element.
fn flattenInitialArray(
    allocator: std.mem.Allocator,
    value: std.json.Value,
    out: *std.ArrayListUnmanaged([]const u8),
) !void {
    switch (value) {
        .array => |items| for (items.items) |item| try flattenInitialArray(allocator, item, out),
        .string, .number_string => |s| try out.append(allocator, try allocator.dupe(u8, s)),
        .integer => |n| try out.append(allocator, try std.fmt.allocPrint(allocator, "{d}", .{n})),
        .bool => |b| try out.append(allocator, try allocator.dupe(u8, if (b) "true" else "false")),
        else => try out.append(allocator, try allocator.dupe(u8, "0")),
    }
}

/// F-0473: whether a state field's (leaf) type is boolean, spelled
/// `boolean` (every compiler) or `bool` (alias), scalar or as the innermost
/// element of a (nested) `FixedArray<..., N>`.
fn isBooleanLeafType(type_name: []const u8) bool {
    var leaf = std.mem.trim(u8, type_name, " ");
    if (std.mem.lastIndexOf(u8, leaf, "FixedArray<")) |i| {
        leaf = leaf[i + "FixedArray<".len ..];
        if (std.mem.indexOfScalar(u8, leaf, ',')) |c| leaf = leaf[0..c];
        leaf = std.mem.trim(u8, leaf, " ");
    }
    return std.mem.eql(u8, leaf, "boolean") or std.mem.eql(u8, leaf, "bool");
}

/// F-0473: a JSON boolean, or an array (any depth) whose leaves all are.
fn allJsonBools(v: std.json.Value) bool {
    return switch (v) {
        .bool => true,
        .array => |items| blk: {
            for (items.items) |item| {
                if (!allJsonBools(item)) break :blk false;
            }
            break :blk true;
        },
        else => false,
    };
}

/// StateField describes a state field in a stateful contract.
pub const StateField = struct {
    name: []const u8 = &.{},
    type_name: []const u8 = &.{},
    /// Declaration position among ALL (expanded) properties, initialized ones
    /// included. Ordering only: not a constructor-argument position (F-0182).
    index: i32 = 0,
    /// F-0182: position in `abi.constructor.params` of the argument that
    /// seeds this field at deploy. The compiler sets it exactly when the
    /// field has no initial value. A non-integer JSON value is refused at load.
    ctor_param_index: ?i64 = null,
    initial_value: ?[]const u8 = null, // stored as string representation
    /// A FixedArray field's compile-time default, flattened depth-first into
    /// one string literal per LEAF element. `initial_value` cannot carry it:
    /// the JSON is an array (nested, for a nested FixedArray), not a scalar.
    /// A null here on a `fixed_array` field means "no compile-time default",
    /// not "all zeros" — the two used to be indistinguishable because the
    /// array was dropped on parse, and the field silently deployed as zeros.
    initial_array: ?[][]const u8 = null,
    /// When non-null, this state field is a logical FixedArray that expands
    /// into `fixed_array.synthetic_names.len` scalar slots. The SDK flattens
    /// array-typed state values on write and regroups them on read.
    fixed_array: ?FixedArrayInfo = null,

    pub fn deinit(self: *StateField, allocator: std.mem.Allocator) void {
        if (self.name.len > 0) allocator.free(self.name);
        if (self.type_name.len > 0) allocator.free(self.type_name);
        if (self.initial_value) |iv| allocator.free(iv);
        if (self.initial_array) |ia| {
            for (ia) |leaf| allocator.free(leaf);
            allocator.free(ia);
        }
        if (self.fixed_array) |*fa| fa.deinit(allocator);
        self.* = .{};
    }

    pub fn fromJsonValue(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !StateField {
        var field = StateField{};
        errdefer field.deinit(allocator);

        if (obj.get("name")) |v| {
            if (v == .string) field.name = try allocator.dupe(u8, v.string);
        }
        if (obj.get("type")) |v| {
            if (v == .string) field.type_name = try allocator.dupe(u8, v.string);
        }
        if (obj.get("index")) |v| {
            if (v == .integer) field.index = try artifactInt(i32, v); // F-0643
        }
        if (obj.get("ctorParamIndex")) |v| {
            // F-0182: never coerce a non-integer (1.5, "0", true) into an index.
            if (v != .integer) return error.InvalidArtifact;
            field.ctor_param_index = v.integer;
        }
        if (obj.get("initialValue")) |v| {
            // F-0473 (review): a boolean field's initial value must be a JSON
            // boolean (per leaf for a FixedArray). Both `"true"` and `true`
            // are stored as the same text below, so the JSON kind is checked
            // here, where it is still known; the peer SDKs refuse a string.
            if (v != .null and isBooleanLeafType(field.type_name) and !allJsonBools(v)) {
                return error.InvalidArtifact;
            }
            switch (v) {
                .string => |s| field.initial_value = try allocator.dupe(u8, s),
                .integer => |n| {
                    field.initial_value = try std.fmt.allocPrint(allocator, "{d}", .{n});
                },
                .bool => |b| {
                    field.initial_value = try allocator.dupe(u8, if (b) "true" else "false");
                },
                .array => {
                    var leaves: std.ArrayListUnmanaged([]const u8) = .empty;
                    errdefer {
                        for (leaves.items) |leaf| allocator.free(leaf);
                        leaves.deinit(allocator);
                    }
                    try flattenInitialArray(allocator, v, &leaves);
                    field.initial_array = try leaves.toOwnedSlice(allocator);
                },
                else => {},
            }
        }
        if (obj.get("fixedArray")) |v| {
            if (v == .object) {
                var fa = FixedArrayInfo{};
                errdefer fa.deinit(allocator);
                if (v.object.get("elementType")) |et| {
                    if (et == .string) fa.element_type = try allocator.dupe(u8, et.string);
                }
                if (v.object.get("length")) |ln| {
                    // F-0643: a negative, float or oversized length used to
                    // panic in the cast (or be skipped); refuse it.
                    fa.length = try artifactInt(u32, ln);
                }
                // `syntheticNames` is REQUIRED, and must be an array of
                // strings — `packages/runar-ir-schema/src/artifact.ts` types it
                // `syntheticNames: string[]`. Refuse anything else outright
                // (the posture `8c989dda` took for a JSON float on the `--ir`
                // boundary) rather than parse what we can:
                //
                //  - skipping a non-string entry used to publish the
                //    full-length slice with UNINITIALISED members, which
                //    `FixedArrayInfo.deinit` then handed to `allocator.free`;
                //  - truncating to the entries that did parse is no better.
                //    These names are positional — entry k names state slot k
                //    and `serializeState` writes one word per entry — so a
                //    short list writes a short state section, the unspendable
                //    case.
                //
                // A hand-written artifact is the only way to get here; a
                // compiler-produced one always carries the full list.
                const sn = v.object.get("syntheticNames") orelse return error.MalformedSyntheticNames;
                if (sn != .array) return error.MalformedSyntheticNames;
                var names = try allocator.alloc([]const u8, sn.array.items.len);
                var filled: usize = 0;
                errdefer {
                    for (names[0..filled]) |n| allocator.free(n);
                    allocator.free(names);
                }
                for (sn.array.items) |it| {
                    if (it != .string) return error.MalformedSyntheticNames;
                    names[filled] = try allocator.dupe(u8, it.string);
                    filled += 1;
                }
                fa.synthetic_names = names;
                field.fixed_array = fa;
            }
        }

        return field;
    }
};

/// ConstructorSlot describes where a constructor parameter placeholder
/// resides in the compiled script (byte offset of the OP_0 placeholder).
pub const ConstructorSlot = struct {
    param_index: i32,
    byte_offset: i32,
    /// When set, the exact number of bytes every deployment pushes at this
    /// slot (`matchesArtifact` checks it).
    fixed_value_byte_length: ?i32 = null,
};

/// CodeSepIndexSlot describes where a codeSeparatorIndex placeholder (OP_0)
/// resides in the template script. The SDK substitutes these at deployment
/// time with the adjusted codeSeparatorIndex value that accounts for
/// constructor arg expansion.
pub const CodeSepIndexSlot = struct {
    byte_offset: i32,
    code_sep_index: i32,
};

/// N-051 -- a `verify_code_part_len` length field whose value is only known at
/// deploy time (a variable-width readonly constructor arg is baked into the
/// code part). `byte_offset` is the TEMPLATE byte offset of the first of the 4
/// little-endian length bytes (the byte after the `04` push opcode). The SDK
/// overwrites those 4 bytes with the deployed code-part length.
pub const CodePartLenSlot = struct {
    byte_offset: i32,
};

// ---------------------------------------------------------------------------
// StateValue — dynamically-typed value used in contract state
// ---------------------------------------------------------------------------

/// StateValue is a tagged union for contract state values and method arguments.
pub const StateValue = union(enum) {
    int: i64,
    /// Arbitrary-precision integer stored as a decimal string (owned).
    /// Used for values that exceed the i64 range.
    big_int: []const u8,
    boolean: bool,
    bytes: []const u8, // hex-encoded
    /// A (possibly nested) array of scalar StateValues — produced when the
    /// SDK deserializes a FixedArray state field, or passed by the user when
    /// constructing such a field. Leaves may only be scalar StateValues; the
    /// flatten/regroup helpers in `sdk_state.zig` walk the tree linearly.
    array_value: []const StateValue,
    /// Issue #106: the producer-side EmptySig marker for the deliberately-empty
    /// branch of an OR-CHECKSIG method — `checkSig(sigA, pkA) || checkSig(sigB,
    /// pkB)`, where `||` lowers to the non-lazy OP_BOOLOR so BOTH OP_CHECKSIGs
    /// run. Only the matching branch supplies a real signature; the failing
    /// branch MUST push an empty signature (OP_0) or BIP146 NULLFAIL rejects the
    /// whole spend. Distinct from `.int = 0` (the auto-sign sentinel), so the
    /// auto-sign collectors never treat it as auto-sign and never sign it —
    /// `encodeArg` emits OP_0 (00) for it. See `EMPTY_SIG`.
    empty_sig,

    pub fn deinit(self: StateValue, allocator: std.mem.Allocator) void {
        switch (self) {
            .bytes => |b| allocator.free(b),
            .big_int => |s| allocator.free(s),
            .array_value => |items| {
                for (items) |it| it.deinit(allocator);
                allocator.free(items);
            },
            else => {},
        }
    }

    pub fn clone(self: StateValue, allocator: std.mem.Allocator) !StateValue {
        return switch (self) {
            .int => |n| .{ .int = n },
            .big_int => |s| .{ .big_int = try allocator.dupe(u8, s) },
            .boolean => |b| .{ .boolean = b },
            .bytes => |b| .{ .bytes = try allocator.dupe(u8, b) },
            .empty_sig => .empty_sig,
            .array_value => |items| blk: {
                var copy = try allocator.alloc(StateValue, items.len);
                for (items, 0..) |it, i| copy[i] = try it.clone(allocator);
                break :blk .{ .array_value = copy };
            },
        };
    }
};

/// Issue #106: the EmptySig marker value. Pass as the call arg for the
/// non-matching Sig slot of an OR-CHECKSIG method: the SDK pushes OP_0 for it
/// and never signs it, distinct from `.int = 0` (auto-sign) and an explicit
/// hex-bytes value. Wire-byte parity with the TS SDK (which encodes "00").
pub const EMPTY_SIG: StateValue = .empty_sig;

// ---------------------------------------------------------------------------
// PreparedCall — deferred-signing handoff for multi-signer flows
// ---------------------------------------------------------------------------
//
// Returned by `RunarContract.prepareCall(...)`. Contains:
//   - the prepared (unsigned-as-to-Sig-params) tx hex
//   - one BIP-143 sighash per `Sig` placeholder, parallel to `sig_indices`
//   - opaque internals consumed by `RunarContract.finalizeCall(...)`
//
// Mirrors Go `PreparedCall`, Rust `PreparedCall`, Java `PreparedCall`,
// Python `PreparedCall`, Ruby `PreparedCall`. The opaque fields (after
// the public coordination surface) are an intentionally-narrow subset of
// what the corresponding Ruby/Go structs carry. They serve both stateless and
// stateful calls; the stateful ones (preimage, state before and after, and so
// on) stay empty for a stateless contract.

pub const PreparedCall = struct {
    /// Tx hex with 72-byte zero-filled placeholders at every Sig slot.
    /// Public so external signing UIs can display / inspect the tx.
    tx_hex: []u8,
    /// One 32-byte BIP-143 digest per `Sig` placeholder, parallel to
    /// `sig_indices`. Each entry is hex-encoded (64 chars).
    sighashes: [][]const u8,
    /// User-arg index (in the user-visible parameter list) that each
    /// sighash corresponds to. Same order as `sighashes`.
    sig_indices: []usize,

    // ------------------ opaque, consumed by finalizeCall -----------------
    method_name: []u8,
    /// Owned copies of resolved args (with placeholder Sigs).
    resolved_args: []StateValue,
    contract_utxo: UTXO,
    is_stateful: bool,
    /// New locking script for stateful continuation; empty for stateless.
    new_locking_script: []u8,
    new_satoshis: i64,

    // -------- stateful-only opaque plumbing (zero-sized for stateless) ---
    //
    // N-213: there is deliberately NO op_push_tx_sig field. Post-BUG-100 the
    // OP_PUSH_TX signature is derived ON-CHAIN from preimage --
    // buildStatefulUnlockScript's signature parameter is accepted for
    // call-site compatibility but ignored (see its "_ = op_sig_hex" discard),
    // so there was nothing for finalizeCall to rebuild from here. Mirrors
    // F-369's TS fix.
    /// Hex-encoded BIP-143 preimage embedded in the stateful unlock.
    preimage: []u8 = &.{},
    /// Hex-encoded method-selector push (for multi-method stateful contracts);
    /// empty when the contract has only one public method.
    method_selector: []u8 = &.{},
    /// True when the method's ABI declared a `_changePKH` parameter.
    needs_change: bool = false,
    /// Unlocking script is prefixed with _codePart (issue #100).
    method_uses_code_part: bool = false,
    /// Hex-encoded change-recipient PKH; null for terminal-stateful methods.
    change_pkh: []u8 = &.{},
    /// Change amount that was baked into the unlock script's
    /// `_changeAmount` push during convergence.
    change_amount: i64 = 0,
    /// True when the method's ABI declared a `_newAmount` parameter.
    needs_new_amount: bool = false,
    /// OP_CODESEPARATOR byte offset, or -1 if absent. Needed at finalize
    /// time so the rebuilt unlock keeps the same subscript boundary the
    /// preimage was computed over.
    code_sep_idx: i32 = -1,
    /// Pre-resolved intent-intrinsic witness hex (PUSHDATA-encoded
    /// `_prevOutScript_*` followed by `_serialisedOutputs`, ABI order).
    /// Empty when the method has no auto-injected intent params. The
    /// stateful unlock script reuses this verbatim at finalize time.
    intent_witness_hex: []u8 = &.{},
    /// The contract's state before prepareCall advanced it (restored when
    /// finalizeCall fails) and the post-call state it advanced to (re-applied
    /// when a retried finalizeCall of the same PreparedCall succeeds). Owned;
    /// finalizeCall moves one of them into the contract.
    state_before: ?[]StateValue = null,
    state_after: ?[]StateValue = null,

    pub fn deinit(self: *PreparedCall, allocator: std.mem.Allocator) void {
        allocator.free(self.tx_hex);
        for (self.sighashes) |sh| allocator.free(sh);
        if (self.sighashes.len > 0) allocator.free(self.sighashes);
        if (self.sig_indices.len > 0) allocator.free(self.sig_indices);
        allocator.free(self.method_name);
        for (self.resolved_args) |a| a.deinit(allocator);
        if (self.resolved_args.len > 0) allocator.free(self.resolved_args);
        var u = self.contract_utxo;
        u.deinit(allocator);
        if (self.new_locking_script.len > 0) allocator.free(self.new_locking_script);
        if (self.preimage.len > 0) allocator.free(self.preimage);
        if (self.method_selector.len > 0) allocator.free(self.method_selector);
        if (self.change_pkh.len > 0) allocator.free(self.change_pkh);
        if (self.intent_witness_hex.len > 0) allocator.free(self.intent_witness_hex);
        inline for (.{ self.state_before, self.state_after }) |opt| {
            if (opt) |vals| {
                for (vals) |v| v.deinit(allocator);
                allocator.free(vals);
            }
        }
        self.* = .{
            .tx_hex = &.{},
            .sighashes = &.{},
            .sig_indices = &.{},
            .method_name = &.{},
            .resolved_args = &.{},
            .contract_utxo = .{ .txid = &.{}, .output_index = 0, .satoshis = 0, .script = &.{} },
            .is_stateful = false,
            .new_locking_script = &.{},
            .new_satoshis = 0,
        };
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "RunarArtifact.fromJson parses minimal artifact" {
    const json =
        \\{"contractName":"Test","version":"1","compilerVersion":"1.0","script":"5100","asm":"OP_1 OP_0",
        \\"abi":{"constructor":{"params":[]},"methods":[{"name":"unlock","params":[],"isPublic":true}]},
        \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
    ;
    var artifact = try RunarArtifact.fromJson(std.testing.allocator, json);
    defer artifact.deinit();

    try std.testing.expectEqualStrings("Test", artifact.contract_name);
    try std.testing.expectEqualStrings("5100", artifact.script);
    try std.testing.expectEqual(@as(usize, 1), artifact.abi.methods.len);
    try std.testing.expectEqualStrings("unlock", artifact.abi.methods[0].name);
    try std.testing.expect(artifact.abi.methods[0].is_public);
}

test "RunarArtifact.fromJson parses stateful artifact with constructor slots" {
    const json =
        \\{"contractName":"Counter","version":"1","compilerVersion":"1.0","script":"005100","asm":"OP_0 OP_1 OP_0",
        \\"abi":{"constructor":{"params":[{"name":"count","type":"int"}]},"methods":[{"name":"increment","params":[],"isPublic":true}]},
        \\"stateFields":[{"name":"count","type":"int","index":0}],
        \\"constructorSlots":[{"paramIndex":0,"byteOffset":0}],
        \\"codeSeparatorIndex":2,"buildTimestamp":"2024-01-01"}
    ;
    var artifact = try RunarArtifact.fromJson(std.testing.allocator, json);
    defer artifact.deinit();

    try std.testing.expectEqualStrings("Counter", artifact.contract_name);
    try std.testing.expectEqual(@as(usize, 1), artifact.state_fields.len);
    try std.testing.expectEqualStrings("count", artifact.state_fields[0].name);
    try std.testing.expectEqual(@as(usize, 1), artifact.constructor_slots.len);
    try std.testing.expectEqual(@as(i32, 0), artifact.constructor_slots[0].byte_offset);
    try std.testing.expectEqual(@as(i32, 2), artifact.code_separator_index.?);
    try std.testing.expect(artifact.isStateful());
}
