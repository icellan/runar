//! Issue #123 — mode-aware @sighash codegen parity (Zig tier).
//!
//! The declared @sighash mode changes the compiled locking script in EXACTLY
//! two ways relative to the default ALL|FORKID (0x41):
//!   1. the auto-injected `extractSigHashType(pre) === <mode>` assert push, and
//!   2. the OP_PUSH_TX binding blob's appended DER sighash flag byte.
//! Both are a single flag byte (0x41 -> declared mode). This is byte-for-byte
//! the same transformation the TypeScript reference applies (411525a8), so a
//! @sighash SINGLE|FORKID method emits 0x43 in both positions and ANYONECANPAY
//! emits 0xC1 — identical to the TS output.
//!
//! Two layers of assertion: (1) DELTA tests prove the sighash output equals the
//! default output with only the flag byte(s) changed; (2) fold-OFF golden tests
//! (below) assert byte-for-byte equality with the TypeScript reference output
//! (the Go tier's pinned goldens: default / SINGLE 0x43 / ANYONECANPAY 0xC1).

const std = @import("std");
const compiler_api = @import("../compiler_api.zig");

fn counterSrc(comptime directive: []const u8) []const u8 {
    return "import { StatefulSmartContract } from 'runar-lang';\n" ++
        "class Counter extends StatefulSmartContract {\n" ++
        "  n: bigint;\n" ++
        "  constructor(n: bigint) { super(n); this.n = n; }\n" ++
        "  " ++ directive ++ "\n" ++
        "  public bump(): void { this.addOutput(1000n, this.n); }\n" ++
        "}\n";
}

fn fundSrc(comptime directive: []const u8) []const u8 {
    return "import { StatefulSmartContract } from 'runar-lang';\n" ++
        "class Fund extends StatefulSmartContract {\n" ++
        "  raised: bigint;\n" ++
        "  constructor(raised: bigint) { super(raised); this.raised = raised; }\n" ++
        "  " ++ directive ++ "\n" ++
        "  public pledge(amount: bigint): void { this.raised = this.raised + amount; }\n" ++
        "}\n";
}

/// #180 / #213: the default-mode script carries the `_changePKH` entry width
/// gate (`<d> OP_PICK OP_SIZE 0x14 OP_NUMEQUALVERIFY OP_DROP`, 7 bytes) right
/// after the `61ab` prologue; a SINGLE continuation drops `_changePKH`, so it
/// has none. Remove it so the two prologues line up byte-for-byte again.
fn stripChangePkhGate(a: std.mem.Allocator, dflt: []const u8) ![]u8 {
    try std.testing.expectEqualStrings("8201149d75", dflt[8..18]);
    return std.mem.concat(a, u8, &.{ dflt[0..4], dflt[18..] });
}

/// Assert `single` equals `base` except at positions where the byte differs,
/// where `base` MUST read `expect_from` and `single` MUST read `expect_to`.
/// Returns the number of differing bytes. Both hex strings must be equal length.
fn assertFlagSwapOnly(base: []const u8, mode: []const u8, expect_from: []const u8, expect_to: []const u8) !usize {
    try std.testing.expectEqual(base.len, mode.len);
    var i: usize = 0;
    var diffs: usize = 0;
    while (i + 1 < base.len) : (i += 2) {
        const b = base[i .. i + 2];
        const m = mode[i .. i + 2];
        if (!std.mem.eql(u8, b, m)) {
            diffs += 1;
            try std.testing.expectEqualStrings(expect_from, b);
            try std.testing.expectEqualStrings(expect_to, m);
        }
    }
    return diffs;
}

fn abiSigHash(json: []const u8) ?i64 {
    const marker = "\"sigHashType\":";
    const p = std.mem.indexOf(u8, json, marker) orelse return null;
    const rest = json[p + marker.len ..];
    var end: usize = 0;
    while (end < rest.len and (std.ascii.isDigit(rest[end]))) end += 1;
    return std.fmt.parseInt(i64, rest[0..end], 10) catch null;
}

test "sighash: default == explicit ALL|FORKID (byte-identical, no ABI mode)" {
    const a = std.testing.allocator;
    const dflt = try compiler_api.compileSource(a, counterSrc(""), "Counter.runar.ts");
    defer dflt.deinit(a);
    const all = try compiler_api.compileSource(a, counterSrc("/** @sighash ALL|FORKID */"), "Counter.runar.ts");
    defer all.deinit(a);
    try std.testing.expectEqualStrings(dflt.script_hex, all.script_hex);
    // Neither carries an ABI sigHashType (default is omitted).
    try std.testing.expect(abiSigHash(dflt.artifact_json.?) == null);
    try std.testing.expect(abiSigHash(all.artifact_json.?) == null);
}

test "sighash: SINGLE|FORKID swaps the flag byte 0x41 -> 0x43 (two positions) + ABI mode 67" {
    const a = std.testing.allocator;
    const dflt = try compiler_api.compileSource(a, counterSrc(""), "Counter.runar.ts");
    defer dflt.deinit(a);
    const single = try compiler_api.compileSource(a, counterSrc("/** @sighash SINGLE|FORKID */"), "Counter.runar.ts");
    defer single.deinit(a);

    // N-038 (R64): SINGLE no longer differs ONLY at the two flag bytes — its
    // continuation also drops the change segment and the _changePKH /
    // _changeAmount params (BIP-143 SINGLE commits hash256(output[0]) only),
    // which shifts stack depths from byte 480 on. What stays a pure flag swap
    // is the prologue before that: exactly one byte moves there, the OP_PUSH_TX
    // binding blob's DER sighash byte (388). The second flag byte, the
    // auto-injected `extractSigHashType(pre) === <mode>` push (`01<mode>9d`,
    // at 514, or at 515 under SINGLE, whose state is longer by
    // _spentOutpointHash), is checked in place. The full bytes are pinned by
    // the fold-OFF golden test below.
    const dflt_ng = try stripChangePkhGate(a, dflt.script_hex);
    defer a.free(dflt_ng);
    const diffs = try assertFlagSwapOnly(dflt_ng[0 .. 2 * 480], single.script_hex[0 .. 2 * 480], "41", "43");
    try std.testing.expectEqual(@as(usize, 1), diffs);
    try std.testing.expectEqualStrings("01437e21038ff83d8cf1", single.script_hex[2 * 387 .. 2 * 397]);
    try std.testing.expectEqualStrings("01439d", single.script_hex[2 * 515 .. 2 * 518]);
    try std.testing.expectEqualStrings("01419d", dflt_ng[2 * 514 .. 2 * 517]);
    try std.testing.expect(std.mem.indexOf(u8, single.artifact_json.?, "_changePKH") == null);
    try std.testing.expect(std.mem.indexOf(u8, dflt.artifact_json.?, "_changePKH") != null);
    try std.testing.expectEqual(@as(i64, 0x43), abiSigHash(single.artifact_json.?).?);
}

test "sighash: ALL|ANYONECANPAY|FORKID swaps binding-blob flag to 0xC1 + ABI mode 193" {
    const a = std.testing.allocator;
    // D25: an addOutput body, because a mutate-only contract (fundSrc) maps
    // ALL|ANYONECANPAY|FORKID to SINGLE|ANYONECANPAY|FORKID (0xC3).
    const dflt = try compiler_api.compileSource(a, counterSrc(""), "Counter.runar.ts");
    defer dflt.deinit(a);
    const acp = try compiler_api.compileSource(a, counterSrc("/** @sighash ALL|ANYONECANPAY|FORKID */"), "Counter.runar.ts");
    defer acp.deinit(a);

    // The OP_PUSH_TX binding blob appends `01<flag>` immediately before OP_CAT
    // (7e) + the fixed G-pubkey push (210279be667ef9...). 0xc1 is a raw byte in
    // that position (not script-number encoded), so it stays a clean 1-byte
    // swap: default `0141` -> ACP `01c1`. (The `extractSigHashType === 0xc1`
    // assert push, by contrast, script-number-encodes 0xc1 as 02c100 with a
    // sign byte, so the full script length changes by one byte — matching TS.)
    const blob_all = "01417e21038ff83d8cf1";
    const blob_acp = "01c17e21038ff83d8cf1";
    try std.testing.expect(std.mem.indexOf(u8, dflt.script_hex, blob_all) != null);
    try std.testing.expect(std.mem.indexOf(u8, dflt.script_hex, blob_acp) == null);
    try std.testing.expect(std.mem.indexOf(u8, acp.script_hex, blob_acp) != null);
    // The 0xc1 preimage-type assert push carries the sign byte (02c100).
    try std.testing.expect(std.mem.indexOf(u8, acp.script_hex, "02c100") != null);
    try std.testing.expect(!std.mem.eql(u8, dflt.script_hex, acp.script_hex));
    try std.testing.expectEqual(@as(i64, 0xc1), abiSigHash(acp.artifact_json.?).?);
}

test "sighash: default method has no ABI sigHashType" {
    const a = std.testing.allocator;
    // D25: an addOutput body, because a mutate-only contract defaults to
    // SINGLE (fundSrc("") now carries 0x43).
    const dflt = try compiler_api.compileSource(a, counterSrc(""), "Counter.runar.ts");
    defer dflt.deinit(a);
    try std.testing.expect(abiSigHash(dflt.artifact_json.?) == null);
}

// ---------------------------------------------------------------------------
// Definitive byte==TS golden parity (fold-OFF, matching the Go tier's
// sighash_codegen_test.go goldens which are the TypeScript reference output).
// Runs the pipeline WITHOUT constant folding (the goldens were stamped fold-OFF)
// and asserts byte-for-byte equality with TS.
// ---------------------------------------------------------------------------

const parse_ts = @import("../passes/parse_ts.zig");
const validate = @import("../passes/validate.zig");
const typecheck = @import("../passes/typecheck.zig");
const expand_fixed_arrays = @import("../passes/expand_fixed_arrays.zig");
const anf_lower = @import("../passes/anf_lower.zig");
const ec_optimizer = @import("../passes/ec_optimizer.zig");
const stack_lower = @import("../passes/stack_lower.zig");
const peephole = @import("../passes/peephole.zig");
const emit = @import("../codegen/emit.zig");
const types = @import("../ir/types.zig");

/// Compile a .runar.ts source through the full pipeline with constant folding
/// DISABLED (matching the checked-in fold-OFF goldens), returning the locking
/// script hex extracted from the artifact JSON.
fn compileFoldOff(alloc: std.mem.Allocator, source: []const u8, path: []const u8) ![]const u8 {
    const parsed = parse_ts.parseTs(alloc, source, path);
    if (parsed.errors.len > 0) return error.ParseFailed;
    const contract = parsed.contract orelse return error.ParseFailed;
    const val = try validate.validate(alloc, contract);
    if (val.errors.len > 0) return error.ValidateFailed;
    const tc = try typecheck.typeCheck(alloc, contract);
    if (tc.errors.len > 0) return error.TypeCheckFailed;
    const expanded = try expand_fixed_arrays.expand(alloc, contract);
    if (expanded.errors.len > 0) return error.ExpandFailed;
    var program = try anf_lower.lowerToANF(alloc, expanded.contract);
    // NOTE: constant_fold intentionally skipped (fold-OFF goldens).
    program = try ec_optimizer.optimize(alloc, program);
    const stack_program = try stack_lower.lower(alloc, program);
    const optimized_methods = try peephole.optimize(alloc, stack_program.methods);
    const optimized = types.StackProgram{
        .methods = optimized_methods,
        .contract_name = stack_program.contract_name,
        .properties = stack_program.properties,
        .constructor_params = stack_program.constructor_params,
    };
    const artifact_json = try emit.emitArtifact(alloc, optimized, program);
    const marker = "\"script\":\"";
    const p = std.mem.indexOf(u8, artifact_json, marker) orelse return error.NoScript;
    const rest = artifact_json[p + marker.len ..];
    const end = std.mem.indexOfScalar(u8, rest, '"') orelse return error.NoScript;
    return rest[0..end];
}

// TS-reference goldens (fold-OFF) — byte-identical to the Go tier's constants.
// #180 / #213 re-pin: the TS reference now carries the _changePKH entry width gate (+7 B).
const counter_default_golden = "61ab52798201149d757676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01417e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f82599d517f75016a880261ab7c7e8869768254947f7701007e8101419d7601687f7782012c947f758258947f758258947f778102e803785679016a7e7c58807e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7e547a547a00787c9c9163041976a9147b7e0288ac7e7c58807c7e67007b7577687eaa7b820128947f7701207f75877777";
// N-038 (R64) re-pin: SINGLE commits hash256(output[0]) only, so the continuation drops
// the change segment and the _changePKH/_changeAmount params (674 -> 641 B); TS reference, fold-OFF.
const counter_single_golden = "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686853798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f75820128947f77587f7c817c02e8035279547901447f7701247f75a85679016a7e7b58807e7c8201209d7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e7c58807c7eaa537a820128947f7701207f7587777777";
// F-024 (R14) re-pin: +16 B for the injected _newAmount >= extractAmount(txPreimage) check; the check-stripped ANF re-emits the previous pin exactly.
// #180 / #213 re-pin: the TS reference now carries the _changePKH entry width gate (+7 B).
// D25 re-pin (TS reference, fold-OFF; equals the Go tier's fundAcpScript): a
// mutate-only contract maps ALL|ANYONECANPAY|FORKID to SINGLE|ANYONECANPAY|FORKID
// (0xC3), so the change segment and its params drop out.
const fund_acp_golden = "61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01c37e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f7768686855798252947b7c7f8201299d517f75016a880261ab7c7e8869768254947f7701007e8102c3009d7601687f7782012c947f758258947f75820128947f77587f7c817c78557a937b755279820134947f77587f758154797ca269527901447f7701247f75a87b757c58807c8201209d7e78537a7c7558806b5279016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f7501fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa7c820128947f7701207f758777";

test "sighash golden: default counter == TS reference (fold-OFF)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const hex = try compileFoldOff(arena.allocator(), counterSrc(""), "Counter.runar.ts");
    try std.testing.expectEqualStrings(counter_default_golden, hex);
}

test "sighash golden: SINGLE|FORKID counter == TS reference (0x43, fold-OFF)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const hex = try compileFoldOff(arena.allocator(), counterSrc("/** @sighash SINGLE|FORKID */"), "Counter.runar.ts");
    try std.testing.expectEqualStrings(counter_single_golden, hex);
}

test "sighash golden: ALL|ANYONECANPAY|FORKID fund == TS reference (0xC3 after D25, fold-OFF)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const hex = try compileFoldOff(arena.allocator(), fundSrc("/** @sighash ALL|ANYONECANPAY|FORKID */"), "Fund.runar.ts");
    try std.testing.expectEqualStrings(fund_acp_golden, hex);
}
