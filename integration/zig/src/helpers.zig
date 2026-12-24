const std = @import("std");
const bsvz = @import("bsvz");
const runar = @import("runar");

// ---------------------------------------------------------------------------
// RPC client for communicating with a Bitcoin regtest node.
// Uses std.process.Child to shell out to curl for HTTP communication,
// avoiding Zig std.http.Client API version fragility.
// ---------------------------------------------------------------------------

pub const RpcError = error{
    ConnectionFailed,
    ParseFailed,
    RpcFailed,
    OutOfMemory,
};

fn rpcUrl() []const u8 {
    return std.testing.environ.getPosix("RPC_URL") orelse "http://localhost:18332";
}

fn rpcUser() []const u8 {
    return std.testing.environ.getPosix("RPC_USER") orelse "bitcoin";
}

fn rpcPass() []const u8 {
    return std.testing.environ.getPosix("RPC_PASS") orelse "bitcoin";
}

/// Make a JSON-RPC 1.0 call to the Bitcoin node. Returns the raw "result" JSON string.
/// Uses a temp file for the request body to avoid ARG_MAX limits on large transactions.
pub fn rpcCall(allocator: std.mem.Allocator, method: []const u8, params_json: []const u8) ![]u8 {
    const body = try std.fmt.allocPrint(allocator, "{{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"{s}\",\"params\":{s}}}", .{ method, params_json });
    defer allocator.free(body);

    const user_pass = try std.fmt.allocPrint(allocator, "{s}:{s}", .{ rpcUser(), rpcPass() });
    defer allocator.free(user_pass);

    // Write body to a unique temp file to avoid ARG_MAX limits for large transactions.
    // curl's @filename syntax reads the POST body from the file.
    const io = std.testing.io;
    var tmp_name_buf: [64]u8 = undefined;
    const thread_id = std.Thread.getCurrentId();
    const tmp_name_len = (std.fmt.bufPrint(&tmp_name_buf, "/tmp/runar_rpc_{d}.json", .{thread_id}) catch return RpcError.ConnectionFailed).len;
    const tmp_path = tmp_name_buf[0..tmp_name_len];

    var tmp_file = std.Io.Dir.createFileAbsolute(io, tmp_path, .{}) catch return RpcError.ConnectionFailed;
    tmp_file.writeStreamingAll(io, body) catch {
        tmp_file.close(io);
        return RpcError.ConnectionFailed;
    };
    tmp_file.close(io);
    defer std.Io.Dir.deleteFileAbsolute(io, tmp_path) catch {};

    const at_path = std.fmt.allocPrint(allocator, "@{s}", .{tmp_path}) catch return RpcError.ConnectionFailed;
    defer allocator.free(at_path);

    const result = std.process.run(allocator, io, .{
        .argv = &.{
            "curl",
            "-s",
            "--max-time",
            "600",
            "-u",
            user_pass,
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            at_path,
            rpcUrl(),
        },
        .stdout_limit = .limited(10 * 1024 * 1024),
    }) catch return RpcError.ConnectionFailed;
    defer {
        allocator.free(result.stdout);
        allocator.free(result.stderr);
    }

    if (result.stdout.len == 0) return RpcError.ConnectionFailed;

    return extractJsonResult(allocator, result.stdout);
}

// The node's own message for the most recent RPC that it answered with an
// error (`RpcError.RpcFailed`). Negative tests read it to pin WHY the node
// refused a spend. Truncated to the buffer; the reasons that matter
// ("mandatory-script-verify-flag-failed (...)") are short.
threadlocal var last_rpc_error_buf: [512]u8 = undefined;
threadlocal var last_rpc_error_len: usize = 0;

/// Record `msg` as the node's latest RPC error message (also used by the
/// node-free guard suite's stub node).
pub fn setLastRpcError(msg: []const u8) void {
    const n = @min(msg.len, last_rpc_error_buf.len);
    @memcpy(last_rpc_error_buf[0..n], msg[0..n]);
    last_rpc_error_len = n;
}

/// The node's message for the latest RPC it refused.
pub fn lastRpcError() []const u8 {
    return last_rpc_error_buf[0..last_rpc_error_len];
}

/// Extract the "result" field from a JSON-RPC response body.
fn extractJsonResult(allocator: std.mem.Allocator, response_body: []const u8) ![]u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, response_body, .{}) catch return RpcError.ParseFailed;
    defer parsed.deinit();

    const root = parsed.value;
    if (root != .object) return RpcError.ParseFailed;

    // Check for error
    if (root.object.get("error")) |err_val| {
        if (err_val != .null) {
            setLastRpcError("");
            if (err_val == .object) {
                if (err_val.object.get("message")) |msg| {
                    if (msg == .string) {
                        std.log.warn("RPC error: {s}", .{msg.string});
                        setLastRpcError(msg.string);
                    }
                }
            }
            return RpcError.RpcFailed;
        }
    }

    const result_val = root.object.get("result") orelse return RpcError.ParseFailed;

    // Serialize the result back to JSON string
    return jsonStringify(allocator, result_val);
}

/// Serialize a std.json.Value to a JSON string.
fn jsonStringify(allocator: std.mem.Allocator, value: std.json.Value) ![]u8 {
    return std.fmt.allocPrint(allocator, "{f}", .{std.json.fmt(value, .{})}) catch return RpcError.OutOfMemory;
}

// ---------------------------------------------------------------------------
// Node interaction helpers
// ---------------------------------------------------------------------------

/// Check if the regtest node is reachable.
pub fn isNodeAvailable(allocator: std.mem.Allocator) bool {
    const result = rpcCall(allocator, "getblockchaininfo", "[]") catch return false;
    allocator.free(result);
    return true;
}

/// Hard-fail if the regtest node is not reachable. Call this at the start of
/// every integration test so a missing node is a real failure rather than a
/// silent pass. Matches the fail-fast behaviour of the Go / Python / Ruby /
/// Rust / TypeScript integration suites.
pub fn requireNodeAvailable(allocator: std.mem.Allocator) void {
    if (!isNodeAvailable(allocator)) {
        @panic(
            "regtest node not available. Integration tests require a live node. " ++
            "Start with: cd integration && ./regtest.sh start",
        );
    }
    // GK-BUG-001: reachable is not enough — refuse a mainnet/testnet node, as
    // the Go (EnsureRegtest) and Java (ensureRegtest) suites do.
    ensureRegtestWith(real_node, allocator) catch {
        @panic("SAFETY: the configured node is not on regtest! Refusing to run integration tests.");
    };
}

pub const RegtestGuardError = error{NotRegtest};

/// Pure chain guard (GK-BUG-001): accept only a `getblockchaininfo` result
/// whose `chain` is "regtest".
pub fn checkRegtestChain(allocator: std.mem.Allocator, info_json: []const u8) !void {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, info_json, .{}) catch return RegtestGuardError.NotRegtest;
    defer parsed.deinit();
    if (parsed.value != .object) return RegtestGuardError.NotRegtest;
    const chain = parsed.value.object.get("chain") orelse return RegtestGuardError.NotRegtest;
    if (chain != .string or !std.mem.eql(u8, chain.string, "regtest")) return RegtestGuardError.NotRegtest;
}

/// Ask the node behind `ops` for its chain and refuse anything but regtest.
pub fn ensureRegtestWith(ops: NodeOps, allocator: std.mem.Allocator) !void {
    const info = try ops.getBlockchainInfo(ops.ctx, allocator);
    defer allocator.free(info);
    try checkRegtestChain(allocator, info);
}

/// Get the current block height.
pub fn getBlockCount(allocator: std.mem.Allocator) !i64 {
    const result = try rpcCall(allocator, "getblockchaininfo", "[]");
    defer allocator.free(result);

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, result, .{});
    defer parsed.deinit();

    if (parsed.value != .object) return RpcError.ParseFailed;
    const blocks = parsed.value.object.get("blocks") orelse return RpcError.ParseFailed;
    return blocks.integer;
}

/// Mine n blocks on the regtest node.
pub fn mine(allocator: std.mem.Allocator, n: i64) !void {
    const params = try std.fmt.allocPrint(allocator, "[{d}]", .{n});
    defer allocator.free(params);
    const result = rpcCall(allocator, "generate", params) catch {
        // Try generatetoaddress as fallback
        const addr_result = try rpcCall(allocator, "getnewaddress", "[]");
        defer allocator.free(addr_result);
        const addr = try parseJsonString(allocator, addr_result);
        defer allocator.free(addr);
        const params2 = try std.fmt.allocPrint(allocator, "[{d},\"{s}\"]", .{ n, addr });
        defer allocator.free(params2);
        const r = try rpcCall(allocator, "generatetoaddress", params2);
        allocator.free(r);
        return;
    };
    allocator.free(result);
}

/// Send BTC from the node wallet to an address.
pub fn sendToAddress(allocator: std.mem.Allocator, address: []const u8, btc_amount: f64) ![]u8 {
    const params = try std.fmt.allocPrint(allocator, "[\"{s}\",{d}]", .{ address, btc_amount });
    defer allocator.free(params);
    const result = try rpcCall(allocator, "sendtoaddress", params);
    defer allocator.free(result);
    return parseJsonString(allocator, result);
}

/// Import an address as watch-only.
pub fn importAddress(allocator: std.mem.Allocator, address: []const u8) !void {
    const params = try std.fmt.allocPrint(allocator, "[\"{s}\",\"\",false]", .{address});
    defer allocator.free(params);
    const result = rpcCall(allocator, "importaddress", params) catch return;
    allocator.free(result);
}

/// Broadcast a raw transaction hex. Returns the txid.
///
/// Logs a per-broadcast tx-size line to stderr in the shared integration
/// format ("[runar-integration] tx broadcast: <N> bytes") so CI logs are
/// scannable across all 7 language suites.
pub fn sendRawTransaction(allocator: std.mem.Allocator, tx_hex: []const u8) ![]u8 {
    std.debug.print("[runar-integration] tx broadcast: {d} bytes\n", .{tx_hex.len / 2});
    const params = try std.fmt.allocPrint(allocator, "[\"{s}\"]", .{tx_hex});
    defer allocator.free(params);
    const result = try rpcCall(allocator, "sendrawtransaction", params);
    defer allocator.free(result);
    return parseJsonString(allocator, result);
}

/// Get a raw transaction (verbose mode). Returns the full JSON object as a string.
pub fn getRawTransactionVerbose(allocator: std.mem.Allocator, txid: []const u8) ![]u8 {
    const params = try std.fmt.allocPrint(allocator, "[\"{s}\",1]", .{txid});
    defer allocator.free(params);
    return rpcCall(allocator, "getrawtransaction", params);
}

// ---------------------------------------------------------------------------
// Node-operation seam (GK-BUG-001 / GK-BUG-004)
//
// The funding and broadcast-and-mine helpers take their node calls through
// this table so the node-free guard suite can drive them against a stub node.
// `real_node` is the curl-backed implementation every integration test uses.
// ---------------------------------------------------------------------------

pub const NodeOps = struct {
    ctx: ?*anyopaque = null,
    getBlockchainInfo: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator) anyerror![]u8,
    importAddress: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, address: []const u8) anyerror!void,
    sendToAddress: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, address: []const u8, btc_amount: f64) anyerror![]u8,
    sendRawTransaction: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8) anyerror![]u8,
    mine: *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, n: i64) anyerror!void,
};

fn realGetBlockchainInfo(_: ?*anyopaque, allocator: std.mem.Allocator) anyerror![]u8 {
    return rpcCall(allocator, "getblockchaininfo", "[]");
}
fn realImportAddress(_: ?*anyopaque, allocator: std.mem.Allocator, address: []const u8) anyerror!void {
    return importAddress(allocator, address);
}
fn realSendToAddress(_: ?*anyopaque, allocator: std.mem.Allocator, address: []const u8, btc_amount: f64) anyerror![]u8 {
    return sendToAddress(allocator, address, btc_amount);
}
fn realSendRawTransaction(_: ?*anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8) anyerror![]u8 {
    return sendRawTransaction(allocator, tx_hex);
}
fn realMine(_: ?*anyopaque, allocator: std.mem.Allocator, n: i64) anyerror!void {
    return mine(allocator, n);
}

pub const real_node: NodeOps = .{
    .getBlockchainInfo = realGetBlockchainInfo,
    .importAddress = realImportAddress,
    .sendToAddress = realSendToAddress,
    .sendRawTransaction = realSendRawTransaction,
    .mine = realMine,
};

/// Broadcast and auto-mine 1 block through `ops`. Returns txid.
pub fn broadcastAndMineWith(ops: NodeOps, allocator: std.mem.Allocator, tx_hex: []const u8) ![]u8 {
    const txid = try ops.sendRawTransaction(ops.ctx, allocator, tx_hex);
    errdefer allocator.free(txid);
    // GK-BUG-004: a failed confirming mine is an error, not a success.
    try ops.mine(ops.ctx, allocator, 1);
    return txid;
}

/// Broadcast and auto-mine 1 block. Returns txid.
pub fn broadcastAndMine(allocator: std.mem.Allocator, tx_hex: []const u8) ![]u8 {
    return broadcastAndMineWith(real_node, allocator, tx_hex);
}

// ---------------------------------------------------------------------------
// Wallet management
// ---------------------------------------------------------------------------

pub const Wallet = struct {
    private_key: bsvz.crypto.PrivateKey,
    pub_key_bytes: [33]u8,
    pub_key_hash: [20]u8,
    address: []const u8,
    allocator: std.mem.Allocator,

    pub fn deinit(self: *Wallet) void {
        self.allocator.free(self.address);
    }

    /// Return the pubkey hash as a 40-char hex string.
    pub fn pubKeyHashHex(self: *const Wallet, allocator: std.mem.Allocator) ![]u8 {
        const hex_buf = try allocator.alloc(u8, 40);
        _ = bsvz.primitives.hex.encodeLower(&self.pub_key_hash, hex_buf) catch {
            allocator.free(hex_buf);
            return error.OutOfMemory;
        };
        return hex_buf;
    }

    /// Return the compressed public key as a 66-char hex string.
    pub fn pubKeyHex(self: *const Wallet, allocator: std.mem.Allocator) ![]u8 {
        const hex_buf = try allocator.alloc(u8, 66);
        _ = bsvz.primitives.hex.encodeLower(&self.pub_key_bytes, hex_buf) catch {
            allocator.free(hex_buf);
            return error.OutOfMemory;
        };
        return hex_buf;
    }

    /// Return the P2PKH locking script hex for this wallet.
    pub fn p2pkhScript(self: *const Wallet, allocator: std.mem.Allocator) ![]u8 {
        const pkh_hex = try self.pubKeyHashHex(allocator);
        defer allocator.free(pkh_hex);
        return std.fmt.allocPrint(allocator, "76a914{s}88ac", .{pkh_hex});
    }

    /// Return a runar.LocalSigner for this wallet (regtest network).
    pub fn localSigner(self: *Wallet) !runar.LocalSigner {
        var ls = try runar.LocalSigner.fromBytes(self.private_key.bytes);
        ls.network = .testnet; // regtest uses testnet prefix (0x6f)
        return ls;
    }
};

/// Generate a random ECDSA wallet for regtest.
pub fn newWallet(allocator: std.mem.Allocator) !Wallet {
    // Generate 32 random bytes for the private key using the test-context Io.
    var key_bytes: [32]u8 = undefined;
    std.testing.io.random(&key_bytes);

    // Ensure the key is valid for secp256k1 (not zero, not >= order)
    key_bytes[0] &= 0x7f;
    if (std.mem.allEqual(u8, &key_bytes, 0)) {
        key_bytes[31] = 1;
    }

    const private_key = bsvz.crypto.PrivateKey.fromBytes(key_bytes) catch {
        // Retry with modified bytes
        key_bytes[31] ^= 0x42;
        return newWallet(allocator);
    };
    const public_key = private_key.publicKey() catch return error.OutOfMemory;
    const pub_key_bytes = public_key.toCompressedSec1();
    const pub_key_hash = bsvz.crypto.hash.hash160(&pub_key_bytes);

    // Generate regtest address (version byte 0x6f — same as testnet)
    const address = try bsvz.compat.address.encodeP2pkh(allocator, .testnet, pub_key_hash);

    return .{
        .private_key = private_key,
        .pub_key_bytes = pub_key_bytes,
        .pub_key_hash = pub_key_hash.bytes,
        .address = address,
        .allocator = allocator,
    };
}

/// Fund an address through `ops`: import it, send BTC, mine a block.
pub fn fundAddressWith(ops: NodeOps, allocator: std.mem.Allocator, address: []const u8, btc_amount: f64) ![]u8 {
    // GK-BUG-001: never spend from a non-regtest node's wallet.
    try ensureRegtestWith(ops, allocator);
    try ops.importAddress(ops.ctx, allocator, address);
    const txid = try ops.sendToAddress(ops.ctx, allocator, address, btc_amount);
    errdefer allocator.free(txid);
    // GK-BUG-004: an unconfirmed funding tx must not be reported as funded.
    try ops.mine(ops.ctx, allocator, 1);
    return txid;
}

/// Fund a wallet: import address, send BTC, mine a block.
pub fn fundWallet(allocator: std.mem.Allocator, wallet: *const Wallet, btc_amount: f64) ![]u8 {
    return fundAddressWith(real_node, allocator, wallet.address, btc_amount);
}

// ---------------------------------------------------------------------------
// RPC-based Provider for the Runar SDK
// ---------------------------------------------------------------------------

/// Convert a JSON BTC amount from the node (`amount` / `value`) to satoshis.
/// A double is rounded, not truncated: `0.00994993 * 1e8` is 994992.9999999999,
/// and a one-satoshi shortfall in a funding UTXO's recorded value changes the
/// BIP-143 sighash the SDK signs, so the spend fails with a bad signature.
pub fn btcToSats(v: std.json.Value) i64 {
    return switch (v) {
        .float => |f| @intFromFloat(@round(f * 1e8)),
        .integer => |i| i * 100_000_000,
        else => 0,
    };
}

pub const RPCProvider = struct {
    allocator: std.mem.Allocator,
    /// Number of times the SDK actually handed a transaction to the node.
    ///
    /// Negative tests assert on this. Without it, "the call returned an error"
    /// is ambiguous: the SDK's own `ContractError.CallFailed` covers a
    /// UTXO-fetch failure and a build-time refusal just as much as a node
    /// rejection, so a negative test can pass while the transaction under
    /// attack was never even constructed.
    ///
    /// Assert on it as a DELTA around the attacking call, never as an absolute
    /// `>= 1`. The counter is cumulative and is never reset, and every negative
    /// test deploys its fixture through this same provider instance first — so
    /// `>= 1` is already satisfied before the call under test is made, and
    /// holds whether or not the attack transaction ever reached the node. Even
    /// a delta is not enough since GK-BUG-004: an ACCEPTED tx whose confirming
    /// mine fails is an error after an attempt too. The shape that measures
    /// what a negative test claims is:
    ///
    ///     const probe = rpc_provider.rejectionProbe();
    ///     ... the attacking call ...
    ///     try rpc_provider.expectNodeRejected(probe, helpers.SCRIPT_VERIFY_FAILED);
    ///
    /// `negative_assertion_guard_test.zig` proves the difference and ratchets
    /// the suite against the absolute and bare-delta forms.
    broadcast_attempts: usize = 0,
    /// Broadcasts the node ACCEPTED at sendrawtransaction -- including ones
    /// whose confirming mine then failed. Since GK-BUG-004 that case is an
    /// error too, so "error + moved attempt counter" no longer proves a
    /// rejection; `expectNodeRejected` checks this does NOT move.
    node_accepted: usize = 0,
    /// Broadcasts the node REFUSED at sendrawtransaction (`RpcError.RpcFailed`).
    node_rejections: usize = 0,
    /// The outcome of the most recent broadcast, and the node's message when
    /// it was a refusal.
    last_outcome: BroadcastOutcome = .none,
    last_rejection_buf: [512]u8 = undefined,
    last_rejection_len: usize = 0,
    /// Node calls go through this table; the guard suite swaps in a stub.
    ops: NodeOps = real_node,

    pub const BroadcastOutcome = enum { none, accepted, accepted_mine_failed, node_rejected, other_failure };

    /// Snapshot to take immediately before the attacking call.
    pub const RejectionProbe = struct { attempts: usize, accepted: usize, rejections: usize };

    pub fn init(allocator: std.mem.Allocator) RPCProvider {
        return .{ .allocator = allocator };
    }

    pub fn rejectionProbe(self: *const RPCProvider) RejectionProbe {
        return .{ .attempts = self.broadcast_attempts, .accepted = self.node_accepted, .rejections = self.node_rejections };
    }

    pub fn lastRejection(self: *const RPCProvider) []const u8 {
        return self.last_rejection_buf[0..self.last_rejection_len];
    }

    /// Require that, since `probe`, the call handed at least one transaction
    /// to the node, the node accepted none of them, and the LAST one was
    /// refused by the node with a message containing `reason`.
    pub fn checkNodeRejected(self: *const RPCProvider, probe: RejectionProbe, reason: []const u8) NodeRejectionError!void {
        if (self.broadcast_attempts == probe.attempts) return NodeRejectionError.NeverBroadcast;
        if (self.node_accepted != probe.accepted) return NodeRejectionError.NodeAccepted;
        if (self.node_rejections == probe.rejections or self.last_outcome != .node_rejected) return NodeRejectionError.NeverRuled;
        if (std.mem.indexOf(u8, self.lastRejection(), reason) == null) return NodeRejectionError.WrongReason;
    }

    /// `checkNodeRejected`, logging the evidence when it fails.
    pub fn expectNodeRejected(self: *const RPCProvider, probe: RejectionProbe, reason: []const u8) !void {
        self.checkNodeRejected(probe, reason) catch |err| {
            std.log.err("not a node rejection ({s}): attempts {d}->{d}, accepted {d}->{d}, rejections {d}->{d}, last={s}, node said '{s}', expected '{s}'", .{
                @errorName(err),               probe.attempts,   self.broadcast_attempts,
                probe.accepted,                self.node_accepted, probe.rejections,
                self.node_rejections,          @tagName(self.last_outcome), self.lastRejection(),
                reason,
            });
            return err;
        };
    }

    pub fn provider(self: *RPCProvider) runar.Provider {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    const vtable = runar.Provider.VTable{
        .getTransaction = getTransactionImpl,
        .broadcast = broadcastImpl,
        .getUtxos = getUtxosImpl,
        .getContractUtxo = getContractUtxoImpl,
        .getNetwork = getNetworkImpl,
        .getFeeRate = getFeeRateImpl,
        .getRawTransaction = getRawTransactionImpl,
    };

    fn getTransactionImpl(_: *anyopaque, allocator: std.mem.Allocator, txid: []const u8) runar.sdk_provider.ProviderError!runar.TransactionData {
        const result = getRawTransactionVerbose(allocator, txid) catch return runar.sdk_provider.ProviderError.NetworkError;
        defer allocator.free(result);

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, result, .{}) catch return runar.sdk_provider.ProviderError.NetworkError;
        defer parsed.deinit();

        const root = parsed.value;
        if (root != .object) return runar.sdk_provider.ProviderError.NetworkError;

        // Extract hex
        const raw_hex_val = root.object.get("hex") orelse return runar.sdk_provider.ProviderError.NotFound;
        const raw_hex = allocator.dupe(u8, raw_hex_val.string) catch return runar.sdk_provider.ProviderError.OutOfMemory;
        errdefer allocator.free(raw_hex);

        // Extract outputs
        var outputs_list: std.ArrayListUnmanaged(runar.sdk_types.TxOutput) = .empty;
        errdefer outputs_list.deinit(allocator);

        if (root.object.get("vout")) |vout_val| {
            if (vout_val == .array) {
                for (vout_val.array.items) |vout_item| {
                    if (vout_item != .object) continue;
                    const val_btc = vout_item.object.get("value") orelse continue;
                    const sats = btcToSats(val_btc);
                    var script_hex: []const u8 = "";
                    if (vout_item.object.get("scriptPubKey")) |sp| {
                        if (sp == .object) {
                            if (sp.object.get("hex")) |h| {
                                if (h == .string) script_hex = h.string;
                            }
                        }
                    }
                    const script_dup = allocator.dupe(u8, script_hex) catch return runar.sdk_provider.ProviderError.OutOfMemory;
                    outputs_list.append(allocator, .{ .satoshis = sats, .script = script_dup }) catch return runar.sdk_provider.ProviderError.OutOfMemory;
                }
            }
        }

        const txid_dup = allocator.dupe(u8, txid) catch return runar.sdk_provider.ProviderError.OutOfMemory;

        return .{
            .txid = txid_dup,
            .version = 1,
            .outputs = outputs_list.toOwnedSlice(allocator) catch return runar.sdk_provider.ProviderError.OutOfMemory,
            .raw = raw_hex,
        };
    }

    fn broadcastImpl(ptr: *anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8) runar.sdk_provider.ProviderError![]u8 {
        const self: *RPCProvider = @ptrCast(@alignCast(ptr));
        // Count the ATTEMPT, before the node can reject it — that is exactly
        // what distinguishes a consensus rejection from an SDK-side failure.
        self.broadcast_attempts += 1;
        const txid = self.ops.sendRawTransaction(self.ops.ctx, allocator, tx_hex) catch |err| {
            if (err == RpcError.RpcFailed) {
                self.node_rejections += 1;
                self.last_outcome = .node_rejected;
                const msg = lastRpcError();
                const n = @min(msg.len, self.last_rejection_buf.len);
                @memcpy(self.last_rejection_buf[0..n], msg[0..n]);
                self.last_rejection_len = n;
            } else {
                self.last_outcome = .other_failure;
            }
            return runar.sdk_provider.ProviderError.BroadcastFailed;
        };
        self.node_accepted += 1;
        // GK-BUG-004: a failed confirming mine is an error, not a success --
        // but the node DID accept the spend, which is what node_accepted says.
        self.ops.mine(self.ops.ctx, allocator, 1) catch {
            allocator.free(txid);
            self.last_outcome = .accepted_mine_failed;
            return runar.sdk_provider.ProviderError.BroadcastFailed;
        };
        self.last_outcome = .accepted;
        return txid;
    }

    fn getUtxosImpl(_: *anyopaque, allocator: std.mem.Allocator, address: []const u8) runar.sdk_provider.ProviderError![]runar.UTXO {
        const params = std.fmt.allocPrint(allocator, "[0,9999999,[\"{s}\"]]", .{address}) catch return runar.sdk_provider.ProviderError.OutOfMemory;
        defer allocator.free(params);
        const result = rpcCall(allocator, "listunspent", params) catch return runar.sdk_provider.ProviderError.NetworkError;
        defer allocator.free(result);

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, result, .{}) catch return runar.sdk_provider.ProviderError.NetworkError;
        defer parsed.deinit();

        if (parsed.value != .array) return runar.sdk_provider.ProviderError.NetworkError;

        var utxos: std.ArrayListUnmanaged(runar.UTXO) = .empty;
        errdefer utxos.deinit(allocator);

        for (parsed.value.array.items) |item| {
            if (item != .object) continue;
            const txid_val = item.object.get("txid") orelse continue;
            const vout_val = item.object.get("vout") orelse continue;
            const amount_val = item.object.get("amount") orelse continue;
            const script_val = item.object.get("scriptPubKey") orelse continue;

            const sats = btcToSats(amount_val);

            const txid_str = allocator.dupe(u8, txid_val.string) catch return runar.sdk_provider.ProviderError.OutOfMemory;
            const script_str = allocator.dupe(u8, script_val.string) catch return runar.sdk_provider.ProviderError.OutOfMemory;

            utxos.append(allocator, .{
                .txid = txid_str,
                .output_index = @intCast(vout_val.integer),
                .satoshis = sats,
                .script = script_str,
            }) catch return runar.sdk_provider.ProviderError.OutOfMemory;
        }

        return utxos.toOwnedSlice(allocator) catch return runar.sdk_provider.ProviderError.OutOfMemory;
    }

    fn getContractUtxoImpl(_: *anyopaque, _: std.mem.Allocator, _: []const u8) runar.sdk_provider.ProviderError!?runar.UTXO {
        return null;
    }

    fn getNetworkImpl(_: *anyopaque) []const u8 {
        return "regtest";
    }

    fn getFeeRateImpl(_: *anyopaque) runar.sdk_provider.ProviderError!i64 {
        return 100;
    }

    fn getRawTransactionImpl(_: *anyopaque, allocator: std.mem.Allocator, txid: []const u8) runar.sdk_provider.ProviderError![]u8 {
        const result = getRawTransactionVerbose(allocator, txid) catch return runar.sdk_provider.ProviderError.NetworkError;
        defer allocator.free(result);

        var parsed = std.json.parseFromSlice(std.json.Value, allocator, result, .{}) catch return runar.sdk_provider.ProviderError.NetworkError;
        defer parsed.deinit();

        if (parsed.value != .object) return runar.sdk_provider.ProviderError.NotFound;
        const hex_val = parsed.value.object.get("hex") orelse return runar.sdk_provider.ProviderError.NotFound;
        if (hex_val != .string) return runar.sdk_provider.ProviderError.NotFound;
        return allocator.dupe(u8, hex_val.string) catch return runar.sdk_provider.ProviderError.OutOfMemory;
    }
};

// ---------------------------------------------------------------------------
// Assertion helpers
// ---------------------------------------------------------------------------

/// Broadcast a transaction and expect it to be accepted. Returns the txid.
pub fn assertTxAccepted(allocator: std.mem.Allocator, tx_hex: []const u8) ![]u8 {
    return sendRawTransaction(allocator, tx_hex);
}

/// The reason SV Node gives for a spend whose unlocking script fails (a false
/// assert, a failed checkSig, a script error such as OP_SPLIT out of range).
pub const SCRIPT_VERIFY_FAILED = "mandatory-script-verify-flag-failed";

pub const NodeRejectionError = error{
    /// The node ACCEPTED the transaction.
    NodeAccepted,
    /// The call never handed a transaction to the node (SDK-side failure).
    NeverBroadcast,
    /// The broadcast failed without the node ruling on it (transport etc.).
    NeverRuled,
    /// The node refused it, but not for the expected reason.
    WrongReason,
};

/// Broadcast `tx_hex` through `ops` and require the NODE to refuse it with a
/// message containing `reason`. The old form (`catch return`) passed on ANY
/// error -- an unreachable node, a malformed reply -- so it proved nothing.
pub fn assertTxRejectedWith(ops: NodeOps, allocator: std.mem.Allocator, tx_hex: []const u8, reason: []const u8) !void {
    const txid = ops.sendRawTransaction(ops.ctx, allocator, tx_hex) catch |err| {
        if (err != RpcError.RpcFailed) return NodeRejectionError.NeverRuled;
        if (std.mem.indexOf(u8, lastRpcError(), reason) == null) return NodeRejectionError.WrongReason;
        return;
    };
    allocator.free(txid);
    return NodeRejectionError.NodeAccepted;
}

/// Broadcast a transaction and require the node to refuse it with `reason`.
pub fn assertTxRejected(allocator: std.mem.Allocator, tx_hex: []const u8, reason: []const u8) !void {
    return assertTxRejectedWith(real_node, allocator, tx_hex, reason);
}


// ---------------------------------------------------------------------------
// JSON utility helpers
// ---------------------------------------------------------------------------

/// Parse a JSON string value (strip surrounding quotes).
pub fn parseJsonString(allocator: std.mem.Allocator, json: []const u8) ![]u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, json, .{}) catch return RpcError.ParseFailed;
    defer parsed.deinit();
    if (parsed.value == .string) {
        return allocator.dupe(u8, parsed.value.string);
    }
    return RpcError.ParseFailed;
}
