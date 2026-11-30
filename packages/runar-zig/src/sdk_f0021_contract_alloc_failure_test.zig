//! F-0021 -- `RunarContract` freed buffers twice, or kept pointers to freed
//! buffers, when an allocation failed part-way through an operation. Four
//! shapes, all in sdk_contract.zig:
//!
//!   * prepareCall registered `errdefer free(first_unlock)` and then ALSO freed
//!     `first_unlock` by hand in the `catch` arm of the rebuild's
//!     `buildCallTransaction`, which returns an error and so runs the errdefer.
//!   * call and prepareCall did `free(signed_tx); signed_tx = try dupe(...)`
//!     while an `errdefer free(signed_tx)` was armed, so a failed dupe freed
//!     the old `signed_tx` a second time.
//!   * deploy, call, finalizeCall and setCurrentUtxo released the tracked UTXO
//!     and only then allocated its replacement; setState did the same with the
//!     state. A failed allocation left the contract holding freed memory,
//!     which the next read used and `deinit` freed again.
//!   * call and finalizeCall released an argument slot (the Sig placeholder)
//!     before allocating the value that replaces it, leaving the freed pointer
//!     in the slot for the cleanup to free again.
//!
//! Proves: with one allocation failure injected at every allocation index the
//! operation makes, no pointer that is not live is ever passed to `free`
//! (during the operation or the `deinit` that follows it), and the run past the
//! last allocation succeeds. The stateful sweeps use the shared stateful-merge
//! vector (two contract inputs, one funding input, a Sig param), so the
//! extra-input loops run too. The DebugAllocator only logs a double free and
//! carries on, so the tracker below turns it into a failing assertion.
//!
//! Also proves, for setState and setCurrentUtxo only: no buffer is left live
//! after the failed (or successful) setter and the `deinit` that follows. Those
//! are the two functions whose error-path cleanup this item wrote from scratch.
//!
//! The same no-invalid-free property is swept over three more paths, added
//! on review: call() with a caller-supplied `new_state` and per-input argument
//! overrides (`additional_contract_input_args`), a terminal call()
//! (`terminal_outputs`), and a stateless prepareCall -> finalizeCall. Against
//! the unfixed code all three crash: the first in the errdefer of the
//! per-input argument slice in call(), which walked slots it had not written;
//! the second at the same Sig-placeholder site as the stateless call(); the
//! third when PreparedCall.deinit frees the Sig slot finalizeCall had already
//! released.
//!
//! Does NOT prove:
//!   * freedom from LEAKS on the error paths of call, prepareCall,
//!     finalizeCall and deploy. Buffers still live after a failed call there
//!     are released by the tracker and deliberately not asserted on (several
//!     error paths in these functions and their callees drop buffers on OOM;
//!     that is a different defect from the one this item is about, tracked
//!     separately).
//!   * a use-after-free that only READS: the tracker sees frees, not loads.
//!   * two sites fixed with the same idiom that no sweep here reaches: the
//!     `allPrevouts` substitution in call() and the per-input argument override
//!     in buildExtraContractUnlock (`increment`'s only user param is the
//!     auto-signed Sig, which that function skips before the override).
//!   * that the FIRST of the two per-input argument slices in call() (the
//!     wholesale copy of the primary arguments, used when no override is
//!     given) was ever broken: it is executed here, but no sweep made the
//!     unfixed code fail there. The second one did fail, see above.
//!   * failures of `resize`/`remap`, or ReleaseFast builds.

const std = @import("std");
const types = @import("sdk_types.zig");
const provider_mod = @import("sdk_provider.zig");
const signer_mod = @import("sdk_signer.zig");
const contract_mod = @import("sdk_contract.zig");

const VECTOR_PATH = "../../conformance/sdk-call/stateful-merge-prepared.json";

/// Records every live allocation; flags (and does not forward) a free of a
/// pointer that is not live. While `armed`, fails the allocation whose ordinal
/// equals `fail_index`.
const Tracker = struct {
    backing: std.mem.Allocator,
    live: std.AutoHashMapUnmanaged(usize, Entry) = .empty,
    bad_frees: usize = 0,
    armed: bool = false,
    fail_index: usize = 0,
    alloc_count: usize = 0,
    induced: bool = false,

    const Entry = struct { len: usize, alignment: std.mem.Alignment };
    const book = std.heap.page_allocator;

    fn allocator(self: *Tracker) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = alloc,
            .resize = resize,
            .remap = remap,
            .free = free,
        } };
    }

    /// Release whatever is still live; returns how many buffers that was.
    fn releaseLive(self: *Tracker) usize {
        const n = self.live.count();
        var it = self.live.iterator();
        while (it.next()) |e| {
            const p: [*]u8 = @ptrFromInt(e.key_ptr.*);
            self.backing.rawFree(p[0..e.value_ptr.len], e.value_ptr.alignment, @returnAddress());
        }
        self.live.deinit(book);
        self.live = .empty;
        return n;
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Tracker = @ptrCast(@alignCast(ctx));
        if (self.armed) {
            const ordinal = self.alloc_count;
            self.alloc_count += 1;
            if (ordinal == self.fail_index) {
                self.induced = true;
                return null;
            }
        }
        const p = self.backing.rawAlloc(len, alignment, ra) orelse return null;
        self.live.put(book, @intFromPtr(p), .{ .len = len, .alignment = alignment }) catch @panic("tracker bookkeeping OOM");
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *Tracker = @ptrCast(@alignCast(ctx));
        if (!self.backing.rawResize(m, alignment, new_len, ra)) return false;
        if (self.live.getPtr(@intFromPtr(m.ptr))) |e| e.len = new_len;
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *Tracker = @ptrCast(@alignCast(ctx));
        const np = self.backing.rawRemap(m, alignment, new_len, ra) orelse return null;
        _ = self.live.remove(@intFromPtr(m.ptr));
        self.live.put(book, @intFromPtr(np), .{ .len = new_len, .alignment = alignment }) catch @panic("tracker bookkeeping OOM");
        return np;
    }

    fn free(ctx: *anyopaque, m: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *Tracker = @ptrCast(@alignCast(ctx));
        if (self.live.remove(@intFromPtr(m.ptr))) {
            self.backing.rawFree(m, alignment, ra);
            return;
        }
        self.bad_frees += 1; // not live: a double free. Do not pass it on.
    }
};

fn str(obj: std.json.ObjectMap, key: []const u8) []const u8 {
    return obj.get(key).?.string;
}

fn utxoOf(obj: std.json.ObjectMap) types.UTXO {
    return .{
        .txid = str(obj, "txid"),
        .output_index = @intCast(obj.get("outputIndex").?.integer),
        .satoshis = obj.get("satoshis").?.integer,
        .script = str(obj, "script"),
    };
}

const Path = enum { call, call_new_state, prepare_call, finalize_call, deploy, set_current_utxo, set_state };

fn sweep(comptime path: Path) !void {
    const gpa = std.testing.allocator;
    const raw = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, VECTOR_PATH, gpa, .limited(8 * 1024 * 1024));
    defer gpa.free(raw);
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, raw, .{});
    defer parsed.deinit();
    const v = parsed.value.object;

    const artifact_json = try std.json.Stringify.valueAlloc(gpa, v.get("artifact").?, .{});
    defer gpa.free(artifact_json);
    var artifact = try types.RunarArtifact.fromJson(gpa, artifact_json);
    defer artifact.deinit();

    const cu = utxoOf(v.get("contractUtxo").?.object);
    const eu = utxoOf(v.get("extraContractUtxo").?.object);
    const fu = utxoOf(v.get("fundingUtxo").?.object);
    const new_count = try std.fmt.parseInt(i64, str(v.get("newState").?.object, "count"), 10);

    var fail_index: usize = 0;
    while (fail_index < 100_000) : (fail_index += 1) {
        // Fresh provider and contract per run: a failed call must not be able
        // to hide behind state left by the previous one. Injection is armed
        // around the call under test alone. The provider shares the tracker:
        // MockProvider stores the broadcast hex with the CALLER's allocator and
        // frees it with its own, so the two have to be the same allocator.
        var tracker = Tracker{ .backing = gpa, .fail_index = fail_index };
        const a = tracker.allocator();
        var prov = provider_mod.MockProvider.init(a, "testnet");
        var signer = try signer_mod.LocalSigner.fromHex(str(v, "privKeyHex"));
        {
            const addr = try signer.signer().getAddress(a);
            defer a.free(addr);
            try prov.addUtxo(addr, fu);
        }
        try prov.addKnownOutpoint(cu.txid, cu.output_index, cu.script, cu.satoshis);
        try prov.addKnownOutpoint(eu.txid, eu.output_index, eu.script, eu.satoshis);

        const ctor_obj = v.get("constructorArgs").?.object;
        const ctor_args = [_]types.StateValue{
            .{ .int = try std.fmt.parseInt(i64, str(ctor_obj, "count"), 10) },
            .{ .bytes = str(ctor_obj, "owner") },
        };
        var contract = if (path == .deploy)
            try contract_mod.RunarContract.init(a, &artifact, &ctor_args)
        else
            try contract_mod.RunarContract.fromUtxo(a, &artifact, cu);
        // Give deploy an old tracked UTXO to release, as a redeploy has.
        if (path == .deploy) try contract.setCurrentUtxo(eu);

        const args = [_]types.StateValue{.{ .int = 0 }};
        const extra = [_]types.UTXO{eu};
        const new_state = [_]types.StateValue{.{ .int = new_count }};
        // One override slot for the one extra input; `int 0` in a Sig position
        // means "auto-sign", as it does for the primary input.
        const extra_args = [_][]const types.StateValue{&args};

        tracker.armed = true;
        const ok: bool = switch (path) {
            .call => blk: {
                const txid = contract.call("increment", &args, prov.provider(), signer.signer(), .{
                    .additional_contract_inputs = &extra,
                }) catch break :blk false;
                tracker.armed = false;
                a.free(txid);
                break :blk true;
            },
            // Caller-supplied post-state instead of the ANF interpreter's, and
            // per-input argument overrides (prepareCall refuses those, N-286,
            // so they ride on this sweep).
            .call_new_state => blk: {
                const txid = contract.call("increment", &args, prov.provider(), signer.signer(), .{
                    .additional_contract_inputs = &extra,
                    .additional_contract_input_args = &extra_args,
                    .new_state = &new_state,
                }) catch break :blk false;
                tracker.armed = false;
                a.free(txid);
                break :blk true;
            },
            .prepare_call => blk: {
                var prepared = contract.prepareCall("increment", &args, prov.provider(), signer.signer(), .{
                    .additional_contract_inputs = &extra,
                    .new_state = &new_state,
                }) catch break :blk false;
                tracker.armed = false;
                prepared.deinit(a);
                break :blk true;
            },
            .finalize_call => blk: {
                // Prepare with injection off; only finalizeCall is under test.
                tracker.armed = false;
                var prepared = try contract.prepareCall("increment", &args, prov.provider(), signer.signer(), .{
                    .additional_contract_inputs = &extra,
                    .new_state = &new_state,
                });
                defer prepared.deinit(a);
                const sigs = [_][]const u8{str(v.get("expected").?.object, "primarySignatureHex")};
                tracker.armed = true;
                const txid = contract.finalizeCall(&prepared, &sigs, prov.provider()) catch {
                    tracker.armed = false;
                    break :blk false;
                };
                tracker.armed = false;
                a.free(txid);
                break :blk true;
            },
            .deploy => blk: {
                const txid = contract.deploy(prov.provider(), signer.signer(), .{ .satoshis = cu.satoshis }) catch break :blk false;
                tracker.armed = false;
                a.free(txid);
                break :blk true;
            },
            // The contract already tracks `cu` (fromUtxo), so both setters
            // have an old value to release.
            .set_current_utxo => blk: {
                contract.setCurrentUtxo(eu) catch break :blk false;
                break :blk true;
            },
            // Byte values, so the copy allocates per value and can fail with
            // earlier values already copied (an int copy allocates nothing).
            // setState copies what it is given; it does not check the values
            // against the artifact's state fields.
            .set_state => blk: {
                const byte_state = [_]types.StateValue{ .{ .int = new_count }, .{ .bytes = "aa" ** 20 }, .{ .bytes = "bb" ** 33 } };
                contract.setState(&byte_state) catch break :blk false;
                break :blk true;
            },
        };
        tracker.armed = false;
        contract.deinit();
        prov.deinit();
        const induced = tracker.induced;
        const bad_frees = tracker.bad_frees;
        const still_live = tracker.releaseLive();

        if (bad_frees != 0) {
            std.debug.print("F-0021: allocation failure #{d} in {s}: {d} free(s) of a pointer that was not live\n", .{ fail_index, @tagName(path), bad_frees });
            return error.DoubleFree;
        }
        // The two setters are leak-clean; for the other paths leaks are out of
        // scope here, see header.
        if ((path == .set_state or path == .set_current_utxo) and still_live != 0) {
            std.debug.print("F-0021: allocation failure #{d} in {s}: {d} buffer(s) still live after deinit\n", .{ fail_index, @tagName(path), still_live });
            return error.Leak;
        }
        // A failed call with no injected failure is a broken fixture, not OOM.
        if (!ok) try std.testing.expect(induced);
        // Some OOMs are swallowed on purpose (`getFeeRate() catch 100`), so a
        // success with an injected failure just moves on; the sweep ends at
        // the first run that needed no more allocations than it was given.
        if (ok and !induced) {
            try std.testing.expect(fail_index > 0);
            return;
        }
    }
    return error.SweepNeverCompleted;
}

test "F-0021: stateful call() never frees a buffer twice under allocation failure" {
    try sweep(.call);
}

test "F-0021: stateful call() with new_state and per-input args never frees a buffer twice under allocation failure" {
    try sweep(.call_new_state);
}

test "F-0021: stateful prepareCall() never frees a buffer twice under allocation failure" {
    try sweep(.prepare_call);
}

test "F-0021: finalizeCall() leaves no dangling tracked UTXO under allocation failure" {
    try sweep(.finalize_call);
}

test "F-0021: deploy() leaves no dangling tracked UTXO under allocation failure" {
    try sweep(.deploy);
}

test "F-0021: setCurrentUtxo() leaves no dangling tracked UTXO and no leak under allocation failure" {
    try sweep(.set_current_utxo);
}

test "F-0021: setState() leaves no dangling state and no leak under allocation failure" {
    try sweep(.set_state);
}

// Stateless path: `call()` signs the Sig slot and swaps the 72-byte placeholder
// in `resolved_args` for the real signature. It used to release the placeholder
// first, so a failed copy left the freed placeholder for the cleanup to free.
const STATELESS_ARTIFACT =
    \\{"contractName":"P2PKH","version":"1","compilerVersion":"1.0","script":"5151","asm":"OP_1 OP_1",
    \\"abi":{"constructor":{"params":[]},"methods":[{"name":"unlock","params":[{"name":"sig","type":"Sig"},{"name":"pubKey","type":"PubKey"}],"isPublic":true}]},
    \\"stateFields":[],"constructorSlots":[],"buildTimestamp":"2024-01-01"}
;

const StatelessPath = enum { call, terminal_call, prepare_finalize };

// Well-formed DER signature + SIGHASH_ALL|FORKID byte. The script ("5151")
// never checks it; finalizeCall only splices it into the Sig slot.
const DUMMY_SIG_HEX = "3044" ++ "0220" ++ ("11" ** 32) ++ "0220" ++ ("22" ** 32) ++ "41";

fn statelessSweep(comptime path: StatelessPath) !void {
    const gpa = std.testing.allocator;
    var artifact = try types.RunarArtifact.fromJson(gpa, STATELESS_ARTIFACT);
    defer artifact.deinit();
    const cu: types.UTXO = .{ .txid = "ab" ** 32, .output_index = 0, .satoshis = 10_000, .script = "5151" };

    var fail_index: usize = 0;
    while (fail_index < 100_000) : (fail_index += 1) {
        var tracker = Tracker{ .backing = gpa, .fail_index = fail_index };
        const a = tracker.allocator();
        var prov = provider_mod.MockProvider.init(a, "testnet");
        var signer = try signer_mod.LocalSigner.fromHex("18e14a7b6a307f426a94f8114701e7c8e774e7f9a47e2c2035db29a206321725");
        try prov.addKnownOutpoint(cu.txid, cu.output_index, cu.script, cu.satoshis);
        var contract = try contract_mod.RunarContract.init(a, &artifact, &.{});
        try contract.setCurrentUtxo(cu);

        const args = [_]types.StateValue{ .{ .int = 0 }, .{ .int = 0 } };
        // 10000 in, 3500 out: the rest is fee, a terminal call has no change.
        const term_outputs = [_]types.ContractOutput{
            .{ .script = "76a914" ++ ("aa" ** 20) ++ "88ac", .satoshis = 1500 },
            .{ .script = "51", .satoshis = 2000 },
        };
        tracker.armed = true;
        const ok: bool = switch (path) {
            .call, .terminal_call => blk: {
                const opts: ?types.CallOptions = if (path == .terminal_call) .{ .terminal_outputs = &term_outputs } else null;
                const txid = contract.call("unlock", &args, prov.provider(), signer.signer(), opts) catch break :blk false;
                tracker.armed = false;
                a.free(txid);
                break :blk true;
            },
            // Injection stays armed across both halves, so every allocation of
            // prepareCall and then of finalizeCall is failed in turn.
            .prepare_finalize => blk: {
                var prepared = contract.prepareCall("unlock", &args, prov.provider(), signer.signer(), null) catch break :blk false;
                defer {
                    tracker.armed = false;
                    prepared.deinit(a);
                }
                const sigs = [_][]const u8{DUMMY_SIG_HEX};
                const txid = contract.finalizeCall(&prepared, &sigs, prov.provider()) catch break :blk false;
                tracker.armed = false;
                a.free(txid);
                break :blk true;
            },
        };
        tracker.armed = false;
        contract.deinit();
        prov.deinit();
        const induced = tracker.induced;
        const bad_frees = tracker.bad_frees;
        _ = tracker.releaseLive(); // leaks are out of scope here, see header

        if (bad_frees != 0) {
            std.debug.print("F-0021: allocation failure #{d} in stateless {s}: {d} free(s) of a pointer that was not live\n", .{ fail_index, @tagName(path), bad_frees });
            return error.DoubleFree;
        }
        if (!ok) try std.testing.expect(induced);
        if (ok and !induced) {
            try std.testing.expect(fail_index > 0);
            return;
        }
    }
    return error.SweepNeverCompleted;
}

test "F-0021: stateless call() never frees a Sig placeholder twice under allocation failure" {
    try statelessSweep(.call);
}

test "F-0021: terminal call() never frees a buffer twice under allocation failure" {
    try statelessSweep(.terminal_call);
}

test "F-0021: stateless prepareCall() -> finalizeCall() never frees a buffer twice under allocation failure" {
    try statelessSweep(.prepare_finalize);
}

// Same class, different file (sdk_call.zig): `resolveTerminalOutputs` allocated
// its result undefined and its errdefer walked EVERY slot, so an entry that
// failed to resolve made it free the never-written slots behind it. No OOM
// needed: an output with neither `address` nor `script_hex` is enough.
// Proves the rejection is reported as an error with no invalid free and no
// leak; says nothing about the generated wrappers that call this function.
test "F-0021: resolveTerminalOutputs rejects a bad entry without freeing unwritten slots" {
    const call_mod = @import("sdk_call.zig");
    const outputs = [_]types.TerminalOutput{
        .{ .satoshis = 1, .script_hex = "51" },
        .{ .satoshis = 2 },
        .{ .satoshis = 3, .script_hex = "52" },
    };
    try std.testing.expectError(
        error.InvalidTerminalOutput,
        call_mod.resolveTerminalOutputs(std.testing.allocator, &outputs),
    );
}

fn f0021ResolveTerminalOutputs(allocator: std.mem.Allocator) !void {
    const call_mod = @import("sdk_call.zig");
    const outputs = [_]types.TerminalOutput{
        .{ .satoshis = 1, .script_hex = "51" },
        .{ .satoshis = 2, .script_hex = "52" },
        .{ .satoshis = 3, .script_hex = "53" },
    };
    const resolved = try call_mod.resolveTerminalOutputs(allocator, &outputs);
    call_mod.freeResolvedTerminalOutputs(allocator, resolved);
}

test "F-0021: resolveTerminalOutputs survives OOM at every allocation" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, f0021ResolveTerminalOutputs, .{});
}
