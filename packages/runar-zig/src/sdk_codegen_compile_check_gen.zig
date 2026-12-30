// N-190 — compile-check generator for the Zig typed-wrapper codegen.
//
// `conformance/sdk-codegen/README.md` used to document the Zig runner
// (`sdk_codegen_conformance_test.zig`) as "structural only, no compile step",
// the exact gap that let `sdk_codegen.zig`'s `fromTxId` emit a call to
// `provider.getUtxo(...)` — a method `sdk_provider.zig`'s `Provider.VTable`
// has never had (it ships `getTransaction` / `getUtxos` / `getContractUtxo`
// / `getNetwork` / `getFeeRate` / `getRawTransaction`, matching the
// TypeScript reference's `RunarContract.fromTxId`, which calls
// `provider.getTransaction` and reads `tx.outputs[outputIndex]`).
//
// Zig can't `eval` or in-memory-compile a string the way Java/Python/Ruby's
// codegen conformance runners do, so this program is the "compile the
// generated wrapper" step instead: it builds a minimal fixture artifact,
// calls the real `generateZig`, appends a small `test` block that exercises
// the generated `fromTxId` against a stub `Provider`, and prints the whole
// file to stdout. `build.zig`'s `codegen-compile-check` step feeds that
// output back in as a module importing `"runar-zig"` -> the real SDK, so a
// codegen bug that references a method the real `Provider` doesn't have
// fails to COMPILE, not just a substring check.
//
// What the appended `test` block proves: the generated `fromTxId` for a
// real (if minimal) artifact compiles against the actual `Provider.VTable`
// and `RunarContract.fromUtxo`, fetches via `getTransaction`, accepts a
// valid output index, and refuses both a negative index and one past the
// end of `tx.outputs` with `error.OutputIndexOutOfRange` rather than
// panicking or silently wrapping the wrong output.
// What it does NOT prove: that the restored contract's constructor args,
// state, or locking script are byte-correct for a non-trivial fixture (the
// `Simple` fixture has no constructor params and no state fields precisely
// so this check can stay focused on the Provider call shape), or anything
// about the other 6 tiers' `fromTxId` — this is a Zig-only codegen bug.
//
// N-428 extends the same generate-and-compile pipeline to a STATEFUL wrapper
// (`MergeCounter`, built from `conformance/sdk-call/stateful-merge-prepared.json`)
// and runs the generated `increment` against a MockProvider: the options the
// wrapper declares (`change_pub_key`, `outputs`) must reach the tx it builds.
// Proves: a matching `change_pub_key` is not dropped (a dropped one makes the
// N-426 guard refuse `change_address`), and `outputs` yields one continuation
// output per entry (a dropped one keeps the single contract-UTXO amount).
// Does NOT prove: script validity of the resulting tx, the prepare/finalize
// wrapper methods, or any tier other than Zig.
//
// N-431 stops clearing the stateful artifact's constructor params before
// generating, so the wrapper's `init(allocator, artifact, args)` is compiled
// too, and a test asserts `init(.{count, owner})` yields the same locking
// script as `RunarContract.init` with the same args in ABI order (and that a
// different count changes it). Does NOT prove: init for other param types.
//
// F-0008 adds a test that calls the generated `deploy`. The wrapper declared
// `options: ?sdk.DeployOptions` and forwarded it to `RunarContract.deploy`,
// whose parameter is the non-optional `DeployOptions`; Zig does not coerce an
// optional to its payload, and lazy analysis hid the error because nothing
// ever referenced the generated `deploy`.
// Proves: the generated `deploy` compiles against the real
// `RunarContract.deploy`, broadcasts one tx through a MockProvider, returns a
// 64-hex txid, and forwards `satoshis` (the 1000-sat amount is in the tx).
// Does NOT prove: script validity of the deploy tx, forwarding of the other
// DeployOptions fields, that the generated terminal / stateless / prepare /
// finalize methods compile (still unreferenced here), or any other tier.
//
// F-0020 adds two more generated wrappers, each wrapped in its own namespace
// (every wrapper with a terminal method declares a file-level `TerminalOutput`,
// so two of them cannot share one file scope): a STATELESS one
// (`StatelessWitness`, from `conformance/sdk-call/stateless-witness.json`) and a
// stateful one with a TERMINAL method (`Escrow`, from
// `conformance/sdk-codegen/fixtures/stateful-escrow.json`). Every stateless and
// every stateful-terminal method passed the wrapper's own `TerminalOutput`
// slice to `sdk.resolveTerminalOutputs`, which takes `[]const sdk.TerminalOutput`
// (a distinct struct type), so none of them compiled; lazy analysis hid it
// because no test referenced those methods.
// Proves: the generated stateless `peek` / `spend` / `prepareSpend` +
// `finalizeSpend` compile and broadcast a tx byte-equal to the TS-stamped
// vector; a non-null `outputs` list reaches the tx as the terminal output
// (given as `script_hex` or as `address`); the generated stateful-terminal
// `release` / `prepareRelease` / `finalizeRelease` compile against the real SDK.
// Escrow's non-terminal `claim` is dropped before generating: it would declare a
// second `OutputSpec` that is ambiguous with MergeCounter's file-level one.
// Does NOT prove: that the Escrow methods RUN correctly (its fixture carries a
// placeholder script, so they are only semantically analysed, never called),
// the prepare/finalize peers of a stateful NON-terminal method,
// on-chain acceptance of any tx (no ScriptVM in the Zig tier), the state
// accessors, wrappers for param types beyond bigint / PubKey / Sig, a build
// from a standalone `zig fetch` copy, OOM-injection behaviour, or other tiers.
//
// F-0471 adds a test that calls the generated Escrow `amount()` state
// accessor after `init(.., amount = 7)`: it used to index the state slice by
// the property position (2) instead of the state position (0) and always
// returned null. Proves the accessor returns 7 and frees what it cloned.
const std = @import("std");
const sdk = @import("runar-zig");

const STATELESS_VECTOR_PATH = "../../conformance/sdk-call/stateless-witness.json";
const ESCROW_FIXTURE_PATH = "../../conformance/sdk-codegen/fixtures/stateful-escrow.json";

const VECTOR_PATH = "../../conformance/sdk-call/stateful-merge-prepared.json";

const TEST_BLOCK =
    \\
    \\const testing = std.testing;
    \\
    \\fn buildSimpleArtifact() sdk.RunarArtifact {
    \\    return sdk.RunarArtifact{
    \\        .allocator = testing.allocator,
    \\        .contract_name = "Simple",
    \\        .abi = .{ .constructor = .{ .params = &.{} }, .methods = &.{} },
    \\        // The output below holds this script: fromTxId refuses another one (F-0308).
    \\        .script = "76a914",
    \\        .state_fields = &.{},
    \\    };
    \\}
    \\
    \\/// Stub `Provider` whose `getTransaction` answers with one output, the
    \\/// way the TypeScript reference's `fromTxId` expects to read
    \\/// `tx.outputs[outputIndex]` from. Every other VTable slot refuses —
    \\/// `fromTxId` must not reach them.
    \\const StubOneOutputProvider = struct {
    \\    const VTable = sdk.Provider.VTable;
    \\
    \\    const vtable = VTable{
    \\        .getTransaction = getTransactionImpl,
    \\        .broadcast = broadcastStub,
    \\        .getUtxos = getUtxosStub,
    \\        .getContractUtxo = getContractUtxoStub,
    \\        .getNetwork = getNetworkStub,
    \\        .getFeeRate = getFeeRateStub,
    \\        .getRawTransaction = getRawTransactionStub,
    \\    };
    \\
    \\    fn provider(self: *StubOneOutputProvider) sdk.Provider {
    \\        return .{ .ptr = @ptrCast(self), .vtable = &vtable };
    \\    }
    \\
    \\    fn getTransactionImpl(_: *anyopaque, allocator: std.mem.Allocator, txid: []const u8) sdk.sdk_provider.ProviderError!sdk.sdk_types.TransactionData {
    \\        // `.script` is allocator-owned: TransactionData.deinit frees every
    \\        // entry's script (F-0644), so a string literal here would be an
    \\        // invalid free.
    \\        const outputs = try allocator.alloc(sdk.sdk_types.TxOutput, 1);
    \\        errdefer allocator.free(outputs);
    \\        const script = try allocator.dupe(u8, "76a914");
    \\        errdefer allocator.free(script);
    \\        outputs[0] = .{ .satoshis = 1000, .script = script };
    \\        return .{ .txid = try allocator.dupe(u8, txid), .outputs = outputs };
    \\    }
    \\
    \\    fn broadcastStub(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sdk.sdk_provider.ProviderError![]u8 {
    \\        return sdk.sdk_provider.ProviderError.NetworkError;
    \\    }
    \\
    \\    fn getUtxosStub(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sdk.sdk_provider.ProviderError![]sdk.UTXO {
    \\        return sdk.sdk_provider.ProviderError.NotFound;
    \\    }
    \\
    \\    fn getContractUtxoStub(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sdk.sdk_provider.ProviderError!?sdk.UTXO {
    \\        return null;
    \\    }
    \\
    \\    fn getNetworkStub(_: *anyopaque) []const u8 {
    \\        return "mock";
    \\    }
    \\
    \\    fn getFeeRateStub(_: *anyopaque) sdk.sdk_provider.ProviderError!i64 {
    \\        return 1;
    \\    }
    \\
    \\    fn getRawTransactionStub(_: *anyopaque, _: std.mem.Allocator, _: []const u8) sdk.sdk_provider.ProviderError![]u8 {
    \\        return sdk.sdk_provider.ProviderError.NotFound;
    \\    }
    \\};
    \\
    \\test "N-190: fromTxId re-attaches via the real Provider.getTransaction" {
    \\    var artifact = buildSimpleArtifact();
    \\    var stub = StubOneOutputProvider{};
    \\    var contract = try SimpleContract.fromTxId(testing.allocator, &artifact, "ab" ** 32, 0, stub.provider());
    \\    defer contract.deinit();
    \\}
    \\
    \\test "N-190: fromTxId refuses an out-of-range output index" {
    \\    var artifact = buildSimpleArtifact();
    \\    var stub = StubOneOutputProvider{};
    \\    try testing.expectError(error.OutputIndexOutOfRange, SimpleContract.fromTxId(testing.allocator, &artifact, "ab" ** 32, 1, stub.provider()));
    \\}
    \\
    \\test "N-190: fromTxId refuses a negative output index" {
    \\    var artifact = buildSimpleArtifact();
    \\    var stub = StubOneOutputProvider{};
    \\    try testing.expectError(error.OutputIndexOutOfRange, SimpleContract.fromTxId(testing.allocator, &artifact, "ab" ** 32, -1, stub.provider()));
    \\}
    \\
;

const TEST_BLOCK_STATEFUL =
    \\
    \\const VECTOR = "../../conformance/sdk-call/stateful-merge-prepared.json";
    \\const GUARD = "../../conformance/sdk-call/n426-change-address-guard.json";
    \\
    \\/// Runs the generated `MergeCounterContract.increment(options)` against the
    \\/// vector's contract + funding UTXOs and returns an owned copy of the tx the
    \\/// MockProvider saw broadcast.
    \\fn incrementViaWrapper(options: MergeCounterStatefulCallOptions) ![]u8 {
    \\    const allocator = testing.allocator;
    \\    const raw = try std.Io.Dir.cwd().readFileAlloc(testing.io, VECTOR, allocator, .limited(8 * 1024 * 1024));
    \\    defer allocator.free(raw);
    \\    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    \\    defer parsed.deinit();
    \\    const v = parsed.value.object;
    \\    const artifact_json = try std.json.Stringify.valueAlloc(allocator, v.get("artifact").?, .{});
    \\    defer allocator.free(artifact_json);
    \\    var artifact = try sdk.RunarArtifact.fromJson(allocator, artifact_json);
    \\    defer artifact.deinit();
    \\
    \\    const cu = v.get("contractUtxo").?.object;
    \\    const fu = v.get("fundingUtxo").?.object;
    \\    const contract_utxo = sdk.UTXO{
    \\        .txid = cu.get("txid").?.string,
    \\        .output_index = @intCast(cu.get("outputIndex").?.integer),
    \\        .satoshis = cu.get("satoshis").?.integer,
    \\        .script = cu.get("script").?.string,
    \\    };
    \\    const funding_utxo = sdk.UTXO{
    \\        .txid = fu.get("txid").?.string,
    \\        .output_index = @intCast(fu.get("outputIndex").?.integer),
    \\        .satoshis = fu.get("satoshis").?.integer,
    \\        .script = fu.get("script").?.string,
    \\    };
    \\
    \\    var prov = sdk.MockProvider.init(allocator, "testnet");
    \\    defer prov.deinit();
    \\    var signer = try sdk.LocalSigner.fromHex(v.get("privKeyHex").?.string);
    \\    {
    \\        const addr = try signer.signer().getAddress(allocator);
    \\        defer allocator.free(addr);
    \\        try prov.addUtxo(addr, funding_utxo);
    \\    }
    \\    try prov.addKnownOutpoint(contract_utxo.txid, contract_utxo.output_index, contract_utxo.script, contract_utxo.satoshis);
    \\
    \\    var wrapper = try MergeCounterContract.fromUtxo(allocator, &artifact, contract_utxo);
    \\    defer wrapper.deinit();
    \\    wrapper.connect(prov.provider(), signer.signer());
    \\
    \\    const txid = try wrapper.increment(options);
    \\    allocator.free(txid);
    \\    const sent = prov.getBroadcastedTxs();
    \\    try testing.expectEqual(@as(usize, 1), sent.len);
    \\    return allocator.dupe(u8, sent[0]);
    \\}
    \\
    \\fn countOf(hay: []const u8, needle: []const u8) usize {
    \\    return std.mem.count(u8, hay, needle);
    \\}
    \\
    \\test "N-428: generated wrapper forwards change_pub_key to the SDK call" {
    \\    const allocator = testing.allocator;
    \\    const raw = try std.Io.Dir.cwd().readFileAlloc(testing.io, GUARD, allocator, .limited(1024 * 1024));
    \\    defer allocator.free(raw);
    \\    const g = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    \\    defer g.deinit();
    \\    const state = [_]sdk.StateValue{.{ .int = 1 }};
    \\    // Another key's address WITHOUT its pubkey: the N-426 guard refuses.
    \\    try testing.expectError(error.ChangeAddressMismatch, incrementViaWrapper(.{
    \\        .change_address = g.value.object.get("otherAddress").?.string,
    \\        .new_state = &state,
    \\    }));
    \\    // The same address WITH the matching change_pub_key must reach the SDK
    \\    // and be accepted (dropped by the wrapper -> ChangeAddressMismatch).
    \\    const tx = try incrementViaWrapper(.{
    \\        .change_address = g.value.object.get("otherAddress").?.string,
    \\        .change_pub_key = g.value.object.get("otherPubKeyHex").?.string,
    \\        .new_state = &state,
    \\    });
    \\    defer allocator.free(tx);
    \\}
    \\
    \\test "N-428: generated wrapper forwards outputs to the SDK call" {
    \\    const allocator = testing.allocator;
    \\    const state = [_]sdk.StateValue{.{ .int = 1 }};
    \\    // 7000 sat as 8-byte LE. The vector's continuation keeps the contract
    \\    // UTXO's 10000 sat unless `outputs` overrides it.
    \\    const sats_7000 = "581b000000000000";
    \\    const plain = try incrementViaWrapper(.{ .new_state = &state });
    \\    defer allocator.free(plain);
    \\    try testing.expectEqual(@as(usize, 0), countOf(plain, sats_7000));
    \\    const specs = [_]OutputSpec{.{ .satoshis = 7000, .state = &state }};
    \\    const multi = try incrementViaWrapper(.{ .outputs = &specs });
    \\    defer allocator.free(multi);
    \\    try testing.expectEqual(@as(usize, 1), countOf(multi, sats_7000));
    \\}
    \\
    \\test "N-431: generated init(args) yields the same locking script as the direct SDK" {
    \\    const allocator = testing.allocator;
    \\    const raw = try std.Io.Dir.cwd().readFileAlloc(testing.io, VECTOR, allocator, .limited(8 * 1024 * 1024));
    \\    defer allocator.free(raw);
    \\    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    \\    defer parsed.deinit();
    \\    const v = parsed.value.object;
    \\    const artifact_json = try std.json.Stringify.valueAlloc(allocator, v.get("artifact").?, .{});
    \\    defer allocator.free(artifact_json);
    \\    var artifact = try sdk.RunarArtifact.fromJson(allocator, artifact_json);
    \\    defer artifact.deinit();
    \\    const owner = v.get("constructorArgs").?.object.get("owner").?.string;
    \\
    \\    var wrapper = try MergeCounterContract.init(allocator, &artifact, .{ .count = 7, .owner = owner });
    \\    defer wrapper.deinit();
    \\    const direct_args = [_]sdk.StateValue{ .{ .int = 7 }, .{ .bytes = owner } };
    \\    var direct = try sdk.RunarContract.init(allocator, &artifact, &direct_args);
    \\    defer direct.deinit();
    \\
    \\    const a = try wrapper.getLockingScript();
    \\    defer allocator.free(a);
    \\    const b = try direct.getLockingScript();
    \\    defer allocator.free(b);
    \\    try testing.expectEqualStrings(b, a);
    \\    // A different count must change the script (state is part of it), so the
    \\    // equality above is not vacuous.
    \\    var other = try MergeCounterContract.init(allocator, &artifact, .{ .count = 8, .owner = owner });
    \\    defer other.deinit();
    \\    const c = try other.getLockingScript();
    \\    defer allocator.free(c);
    \\    try testing.expect(!std.mem.eql(u8, a, c));
    \\}
    \\
    \\test "F-0008: generated deploy(options) compiles and deploys via the SDK" {
    \\    const allocator = testing.allocator;
    \\    const raw = try std.Io.Dir.cwd().readFileAlloc(testing.io, VECTOR, allocator, .limited(8 * 1024 * 1024));
    \\    defer allocator.free(raw);
    \\    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    \\    defer parsed.deinit();
    \\    const v = parsed.value.object;
    \\    const artifact_json = try std.json.Stringify.valueAlloc(allocator, v.get("artifact").?, .{});
    \\    defer allocator.free(artifact_json);
    \\    var artifact = try sdk.RunarArtifact.fromJson(allocator, artifact_json);
    \\    defer artifact.deinit();
    \\    const owner = v.get("constructorArgs").?.object.get("owner").?.string;
    \\    const fu = v.get("fundingUtxo").?.object;
    \\
    \\    var prov = sdk.MockProvider.init(allocator, "testnet");
    \\    defer prov.deinit();
    \\    var signer = try sdk.LocalSigner.fromHex(v.get("privKeyHex").?.string);
    \\    {
    \\        const addr = try signer.signer().getAddress(allocator);
    \\        defer allocator.free(addr);
    \\        try prov.addUtxo(addr, .{
    \\            .txid = fu.get("txid").?.string,
    \\            .output_index = @intCast(fu.get("outputIndex").?.integer),
    \\            .satoshis = fu.get("satoshis").?.integer,
    \\            .script = fu.get("script").?.string,
    \\        });
    \\    }
    \\
    \\    var wrapper = try MergeCounterContract.init(allocator, &artifact, .{ .count = 7, .owner = owner });
    \\    defer wrapper.deinit();
    \\    wrapper.connect(prov.provider(), signer.signer());
    \\
    \\    const txid = try wrapper.deploy(.{ .satoshis = 1000 });
    \\    defer allocator.free(txid);
    \\    try testing.expectEqual(@as(usize, 64), txid.len);
    \\    for (txid) |ch| try testing.expect(std.ascii.isHex(ch));
    \\    const sent = prov.getBroadcastedTxs();
    \\    try testing.expectEqual(@as(usize, 1), sent.len);
    \\    // 1000 sat as 8-byte LE: the options reached the SDK deploy.
    \\    try testing.expectEqual(@as(usize, 1), countOf(sent[0], "e803000000000000"));
    \\}
    \\
;

const TEST_BLOCK_F0020 =
    \\
    \\const STATELESS_VECTOR = "../../conformance/sdk-call/stateless-witness.json";
    \\
    \\const StatelessScenario = enum { peek, spend, prepare_finalize_spend, peek_with_script_output, peek_with_address_output };
    \\
    \\/// Drives the generated STATELESS wrapper on the N-412 vector and returns an
    \\/// owned copy of the broadcast tx. For the three vector scenarios the tx is
    \\/// also compared byte-for-byte with the TS reference.
    \\fn runStatelessWrapper(scenario: StatelessScenario) ![]u8 {
    \\    const allocator = testing.allocator;
    \\    const raw = try std.Io.Dir.cwd().readFileAlloc(testing.io, STATELESS_VECTOR, allocator, .limited(8 * 1024 * 1024));
    \\    defer allocator.free(raw);
    \\    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    \\    defer parsed.deinit();
    \\    const v = parsed.value.object;
    \\    const expected = v.get("expected").?.object;
    \\    const artifact_json = try std.json.Stringify.valueAlloc(allocator, v.get("artifact").?, .{});
    \\    defer allocator.free(artifact_json);
    \\    var artifact = try sdk.RunarArtifact.fromJson(allocator, artifact_json);
    \\    defer artifact.deinit();
    \\
    \\    const cu = v.get("contractUtxo").?.object;
    \\    const fu = v.get("fundingUtxo").?.object;
    \\    const contract_utxo = sdk.UTXO{
    \\        .txid = cu.get("txid").?.string,
    \\        .output_index = @intCast(cu.get("outputIndex").?.integer),
    \\        .satoshis = cu.get("satoshis").?.integer,
    \\        .script = cu.get("script").?.string,
    \\    };
    \\    const funding_utxo = sdk.UTXO{
    \\        .txid = fu.get("txid").?.string,
    \\        .output_index = @intCast(fu.get("outputIndex").?.integer),
    \\        .satoshis = fu.get("satoshis").?.integer,
    \\        .script = fu.get("script").?.string,
    \\    };
    \\
    \\    var prov = sdk.MockProvider.init(allocator, "testnet");
    \\    defer prov.deinit();
    \\    var signer = try sdk.LocalSigner.fromHex(v.get("privKeyHex").?.string);
    \\    {
    \\        const addr = try signer.signer().getAddress(allocator);
    \\        defer allocator.free(addr);
    \\        try prov.addUtxo(addr, funding_utxo);
    \\    }
    \\    try prov.addKnownOutpoint(contract_utxo.txid, contract_utxo.output_index, contract_utxo.script, contract_utxo.satoshis);
    \\
    \\    var wrapper = try stateless_wrapper.StatelessWitnessContract.fromUtxo(allocator, &artifact, contract_utxo);
    \\    defer wrapper.deinit();
    \\    wrapper.connect(prov.provider(), signer.signer());
    \\    try wrapper.inner.setPrevOutScript(0, v.get("prevOutScriptHex").?.string);
    \\
    \\    var want: ?std.json.ObjectMap = null;
    \\    switch (scenario) {
    \\        .peek => {
    \\            want = expected.get("peek").?.object;
    \\            const txid = try wrapper.peek(5, null);
    \\            allocator.free(txid);
    \\        },
    \\        .spend => {
    \\            want = expected.get("spend").?.object;
    \\            const txid = try wrapper.spend(v.get("pubKeyHex").?.string, null);
    \\            allocator.free(txid);
    \\        },
    \\        .prepare_finalize_spend => {
    \\            want = expected.get("spend").?.object;
    \\            var prepared = try wrapper.prepareSpend(v.get("pubKeyHex").?.string, null);
    \\            defer prepared.deinit(allocator);
    \\            const txid = try wrapper.finalizeSpend(&prepared, want.?.get("signatureHex").?.string);
    \\            allocator.free(txid);
    \\        },
    \\        .peek_with_script_output => {
    \\            const outs = [_]stateless_wrapper.TerminalOutput{
    \\                .{ .satoshis = 7000, .script_hex = v.get("prevOutScriptHex").?.string },
    \\            };
    \\            const txid = try wrapper.peek(5, &outs);
    \\            allocator.free(txid);
    \\        },
    \\        .peek_with_address_output => {
    \\            // The signer's own address: its P2PKH script is prevOutScriptHex.
    \\            const addr = try signer.signer().getAddress(allocator);
    \\            defer allocator.free(addr);
    \\            const outs = [_]stateless_wrapper.TerminalOutput{.{ .satoshis = 7000, .address = addr }};
    \\            const txid = try wrapper.peek(5, &outs);
    \\            allocator.free(txid);
    \\        },
    \\    }
    \\
    \\    const sent = prov.getBroadcastedTxs();
    \\    try testing.expectEqual(@as(usize, 1), sent.len);
    \\    if (want) |w| try testing.expectEqualStrings(w.get("referenceTxHex").?.string, sent[0]);
    \\    return allocator.dupe(u8, sent[0]);
    \\}
    \\
    \\test "F-0020: generated stateless peek(x, null) compiles and matches the TS vector" {
    \\    const tx = try runStatelessWrapper(.peek);
    \\    testing.allocator.free(tx);
    \\}
    \\
    \\test "F-0020: generated stateless spend(pubKey, null) compiles and matches the TS vector" {
    \\    const tx = try runStatelessWrapper(.spend);
    \\    testing.allocator.free(tx);
    \\}
    \\
    \\test "F-0020: generated stateless prepareSpend/finalizeSpend compile and match the TS vector" {
    \\    const tx = try runStatelessWrapper(.prepare_finalize_spend);
    \\    testing.allocator.free(tx);
    \\}
    \\
    \\test "F-0020: generated stateless method forwards a non-null outputs list as the terminal output" {
    \\    const allocator = testing.allocator;
    \\    // 7000 sat as 8-byte LE, followed by the 25-byte P2PKH script it pays.
    \\    const terminal_out = "581b000000000000" ++ "1976a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
    \\    const plain = try runStatelessWrapper(.peek);
    \\    defer allocator.free(plain);
    \\    try testing.expectEqual(@as(usize, 0), countOf(plain, terminal_out));
    \\    const by_script = try runStatelessWrapper(.peek_with_script_output);
    \\    defer allocator.free(by_script);
    \\    try testing.expectEqual(@as(usize, 1), countOf(by_script, terminal_out));
    \\    const by_address = try runStatelessWrapper(.peek_with_address_output);
    \\    defer allocator.free(by_address);
    \\    try testing.expectEqual(@as(usize, 1), countOf(by_address, terminal_out));
    \\}
    \\
    \\test "F-0020: generated stateful terminal Sig methods compile against the SDK" {
    \\    // Taking each function's address forces Zig to analyse its body, which a
    \\    // merely-declared (never referenced) method escapes. The Escrow fixture's
    \\    // script is a placeholder, so these are compiled, not called.
    \\    const E = escrow_wrapper.EscrowContract;
    \\    _ = &E.release;
    \\    _ = &E.prepareRelease;
    \\    _ = &E.finalizeRelease;
    \\    const outs = [_]escrow_wrapper.TerminalOutput{.{ .satoshis = 1, .script_hex = "51" }};
    \\    try testing.expectEqual(@as(usize, 1), outs.len);
    \\}
    \\
    \\// F-0471: the generated state accessor indexed `RunarContract.state` by
    \\// `StateField.index` (the property position, 2 for Escrow's `amount`)
    \\// while the state slice is ordered by state-field position (slot 0), so
    \\// `amount()` always returned null. Proves: `init(.., amount = 7)` then
    \\// `amount()` yields `.int == 7`; the testing allocator also checks the
    \\// accessor frees what `getState` cloned. Does NOT prove: accessors for
    \\// byte-string or FixedArray fields, or any call path.
    \\test "F-0471: generated state accessor reads the field at its state position" {
    \\    const allocator = testing.allocator;
    \\    const raw = try std.Io.Dir.cwd().readFileAlloc(testing.io, "../../conformance/sdk-codegen/fixtures/stateful-escrow.json", allocator, .limited(1024 * 1024));
    \\    defer allocator.free(raw);
    \\    var artifact = try sdk.RunarArtifact.fromJson(allocator, raw);
    \\    defer artifact.deinit();
    \\    var wrapper = try escrow_wrapper.EscrowContract.init(allocator, &artifact, .{
    \\        .buyer = "02" ++ "11" ** 32,
    \\        .seller = "03" ++ "22" ** 32,
    \\        .amount = 7,
    \\    });
    \\    defer wrapper.deinit();
    \\    const v = wrapper.amount() orelse return error.TestUnexpectedResult;
    \\    defer v.deinit(allocator);
    \\    try testing.expectEqual(@as(i64, 7), v.int);
    \\}
    \\
;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var artifact = sdk.RunarArtifact{
        .allocator = allocator,
        .contract_name = "Simple",
        .abi = .{ .constructor = .{ .params = &.{} }, .methods = &.{} },
        .state_fields = &.{},
    };

    const wrapper_src = try sdk.generateZig(allocator, &artifact);
    defer allocator.free(wrapper_src);

    // N-428: a stateful wrapper generated from the shared vector's real artifact.
    const raw = try std.Io.Dir.cwd().readFileAlloc(io, VECTOR_PATH, allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();
    const artifact_json = try std.json.Stringify.valueAlloc(allocator, parsed.value.object.get("artifact").?, .{});
    defer allocator.free(artifact_json);
    var stateful_artifact = try sdk.RunarArtifact.fromJson(allocator, artifact_json);
    defer stateful_artifact.deinit();
    const stateful_src = try sdk.generateZig(allocator, &stateful_artifact);
    defer allocator.free(stateful_src);
    // Both wrappers share one file: drop the second one's duplicate imports.
    const import_end_marker = "const sdk = @import(\"runar-zig\");\n\n";
    const import_end = std.mem.indexOf(u8, stateful_src, import_end_marker).? + import_end_marker.len;

    // F-0020: a stateless wrapper and a stateful wrapper with a terminal method.
    const sl_raw = try std.Io.Dir.cwd().readFileAlloc(io, STATELESS_VECTOR_PATH, allocator, .limited(8 * 1024 * 1024));
    defer allocator.free(sl_raw);
    const sl_parsed = try std.json.parseFromSlice(std.json.Value, allocator, sl_raw, .{});
    defer sl_parsed.deinit();
    const sl_json = try std.json.Stringify.valueAlloc(allocator, sl_parsed.value.object.get("artifact").?, .{});
    defer allocator.free(sl_json);
    var stateless_artifact = try sdk.RunarArtifact.fromJson(allocator, sl_json);
    defer stateless_artifact.deinit();
    const stateless_src = try sdk.generateZig(allocator, &stateless_artifact);
    defer allocator.free(stateless_src);
    const stateless_import_end = std.mem.indexOf(u8, stateless_src, import_end_marker).? + import_end_marker.len;

    const escrow_raw = try std.Io.Dir.cwd().readFileAlloc(io, ESCROW_FIXTURE_PATH, allocator, .limited(1024 * 1024));
    defer allocator.free(escrow_raw);
    var escrow_parsed = try std.json.parseFromSlice(std.json.Value, allocator, escrow_raw, .{});
    defer escrow_parsed.deinit();
    // Keep only the terminal methods (see the F-0020 header note on `OutputSpec`).
    {
        const methods = &escrow_parsed.value.object.getPtr("abi").?.object.getPtr("methods").?.array;
        var i: usize = 0;
        while (i < methods.items.len) {
            const is_terminal = if (methods.items[i].object.get("isTerminal")) |t| t.bool else false;
            if (is_terminal) i += 1 else _ = methods.orderedRemove(i);
        }
        if (methods.items.len == 0) return error.EscrowFixtureHasNoTerminalMethod;
    }
    const escrow_json = try std.json.Stringify.valueAlloc(allocator, escrow_parsed.value, .{});
    defer allocator.free(escrow_json);
    var escrow_artifact = try sdk.RunarArtifact.fromJson(allocator, escrow_json);
    defer escrow_artifact.deinit();
    const escrow_src = try sdk.generateZig(allocator, &escrow_artifact);
    defer allocator.free(escrow_src);
    const escrow_import_end = std.mem.indexOf(u8, escrow_src, import_end_marker).? + import_end_marker.len;

    var buf: [4096]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.writeAll(wrapper_src);
    try w.interface.writeAll(stateful_src[import_end..]);
    try w.interface.writeAll("const stateless_wrapper = struct {\n");
    try w.interface.writeAll(stateless_src[stateless_import_end..]);
    try w.interface.writeAll("};\n\nconst escrow_wrapper = struct {\n");
    try w.interface.writeAll(escrow_src[escrow_import_end..]);
    try w.interface.writeAll("};\n");
    try w.interface.writeAll(TEST_BLOCK);
    try w.interface.writeAll(TEST_BLOCK_STATEFUL);
    try w.interface.writeAll(TEST_BLOCK_F0020);
    try w.interface.flush();
}
