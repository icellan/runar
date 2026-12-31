const std = @import("std");
const bsvz = @import("bsvz");
const state = @import("sdk_state.zig");
const envelope_sign = @import("sdk_envelope_sign.zig");

// ---------------------------------------------------------------------------
// Signer interface
// ---------------------------------------------------------------------------

/// Signer abstracts private key operations for signing transactions.
pub const Signer = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        getPublicKey: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8,
        getAddress: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8,
        sign: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8, input_index: usize, subscript_hex: []const u8, satoshis: i64, sighash_type: ?u32) SignerError![]u8,
    };

    /// Returns the hex-encoded compressed public key (66 hex chars). Caller owns result.
    pub fn getPublicKey(self: Signer, allocator: std.mem.Allocator) SignerError![]u8 {
        return self.vtable.getPublicKey(self.ptr, allocator);
    }

    /// Returns the BSV address string. Caller owns result.
    pub fn getAddress(self: Signer, allocator: std.mem.Allocator) SignerError![]u8 {
        return self.vtable.getAddress(self.ptr, allocator);
    }

    /// Sign a transaction input. Returns DER-encoded signature with sighash byte appended, hex-encoded.
    /// Caller owns result.
    pub fn sign(self: Signer, allocator: std.mem.Allocator, tx_hex: []const u8, input_index: usize, subscript_hex: []const u8, satoshis: i64, sighash_type: ?u32) SignerError![]u8 {
        return self.vtable.sign(self.ptr, allocator, tx_hex, input_index, subscript_hex, satoshis, sighash_type);
    }
};

pub const SignerError = error{
    InvalidKey,
    SigningFailed,
    OutOfMemory,
    InvalidEncoding,
    InvalidLength,
    InvalidTransaction,
    /// F-040: sign was handed an empty subscript (BIP-143 scriptCode). A
    /// signature over it is one no OP_CHECKSIG accepts, so it is refused.
    EmptySubscript,
};

// ---------------------------------------------------------------------------
// LocalSigner — private key in memory
// ---------------------------------------------------------------------------

/// LocalSigner holds a private key in memory for signing transactions.
/// Uses bsvz for ECDSA + BIP-143 sighash computation.
pub const LocalSigner = struct {
    private_key: bsvz.crypto.PrivateKey,
    network: bsvz.primitives.network.Network = .mainnet,

    /// Create a LocalSigner from a 32-byte private key.
    pub fn fromBytes(key_bytes: [32]u8) !LocalSigner {
        const private_key = bsvz.crypto.PrivateKey.fromBytes(key_bytes) catch return error.InvalidKey;
        return .{ .private_key = private_key };
    }

    /// Create a LocalSigner from a 64-char hex string.
    pub fn fromHex(hex_key: []const u8) !LocalSigner {
        if (hex_key.len != 64) return error.InvalidKey;
        var key_bytes: [32]u8 = undefined;
        _ = bsvz.primitives.hex.decodeInto(hex_key, &key_bytes) catch return error.InvalidKey;
        return fromBytes(key_bytes);
    }

    /// Return a Signer interface backed by this LocalSigner.
    pub fn signer(self: *LocalSigner) Signer {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    const vtable = Signer.VTable{
        .getPublicKey = getPublicKeyImpl,
        .getAddress = getAddressImpl,
        .sign = signImpl,
    };

    fn getPublicKeyImpl(ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8 {
        const self: *LocalSigner = @ptrCast(@alignCast(ctx));
        const public_key = self.private_key.publicKey() catch return error.InvalidKey;
        const compressed = public_key.toCompressedSec1();
        const hex_buf = allocator.alloc(u8, 66) catch return error.OutOfMemory;
        _ = bsvz.primitives.hex.encodeLower(&compressed, hex_buf) catch {
            allocator.free(hex_buf);
            return error.InvalidEncoding;
        };
        return hex_buf;
    }

    fn getAddressImpl(ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8 {
        const self: *LocalSigner = @ptrCast(@alignCast(ctx));
        const public_key = self.private_key.publicKey() catch return error.InvalidKey;
        return bsvz.compat.address.encodeP2pkhFromPublicKey(allocator, self.network, public_key) catch return error.OutOfMemory;
    }

    fn signImpl(ctx: *anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8, input_index: usize, subscript_hex: []const u8, satoshis: i64, sighash_type: ?u32) SignerError![]u8 {
        const self: *LocalSigner = @ptrCast(@alignCast(ctx));
        // F-040: the subscript is the BIP-143 scriptCode. An empty one yields a
        // signature no OP_CHECKSIG accepts, so refuse it instead of signing.
        if (subscript_hex.len == 0) return error.EmptySubscript;

        const scope = sighash_type orelse (bsvz.transaction.sighash.SigHashType.forkid | bsvz.transaction.sighash.SigHashType.all);

        // Decode transaction
        const tx_bytes = bsvz.primitives.hex.decode(allocator, tx_hex) catch return error.InvalidTransaction;
        defer allocator.free(tx_bytes);
        // F-0328: refuse declared lengths that do not fit before bsvz parses.
        if (!@import("sdk_oppushtx.zig").rawTxFits(tx_bytes)) return error.InvalidTransaction;
        var tx = bsvz.transaction.Transaction.parse(allocator, tx_bytes) catch return error.InvalidTransaction;
        defer tx.deinit(allocator);

        if (input_index >= tx.inputs.len) return error.InvalidTransaction;

        // Decode subscript
        const subscript_bytes = bsvz.primitives.hex.decode(allocator, subscript_hex) catch return error.InvalidEncoding;
        defer allocator.free(subscript_bytes);
        const subscript = bsvz.script.Script.init(subscript_bytes);

        // Compute BIP-143 sighash digest
        const digest = bsvz.transaction.sighash.digest(allocator, &tx, input_index, subscript, satoshis, scope) catch return error.SigningFailed;

        // N-170: bsvz's PrivateKey.signDigest256 derives its ECDSA nonce via
        // Zig stdlib's "Deterministic ECDSA with Additional Randomness" draft,
        // not canonical RFC 6979 (see sdk_envelope_sign.zig's GAP-064 doc
        // comment) -- it folds a 32-byte zero "noise" block into the HMAC-DRBG
        // seed that classic RFC 6979 does not have. The result is a VALID but
        // non-reproducible signature: it verifies, but never matches the
        // RFC-6979 signature every other tier (and conformance/sdk-bip143's
        // fixture) produces for the same (key, digest). Sign with the same
        // canonical RFC-6979 + low-S implementation the signed-envelope wire
        // protocol already uses instead of bsvz's signDigest256.
        var der_buf: [72]u8 = undefined;
        const der = envelope_sign.signDigestLowSDer(self.private_key.bytes, digest.bytes, &der_buf) catch return error.SigningFailed;

        // Build hex: DER bytes + sighash type byte
        const sig_total_len = der.len + 1;
        const hex_result = allocator.alloc(u8, sig_total_len * 2) catch return error.OutOfMemory;
        errdefer allocator.free(hex_result);

        var sig_bytes: [73]u8 = undefined; // max DER + 1
        @memcpy(sig_bytes[0..der.len], der);
        sig_bytes[der.len] = @truncate(scope);

        _ = bsvz.primitives.hex.encodeLower(sig_bytes[0..sig_total_len], hex_result) catch {
            allocator.free(hex_result);
            return error.InvalidEncoding;
        };

        return hex_result;
    }
};

// ---------------------------------------------------------------------------
// MockSigner — deterministic signer for testing
// ---------------------------------------------------------------------------

/// MockSigner returns deterministic values for testing. It does not perform
/// real cryptographic operations.
pub const MockSigner = struct {
    pub_key: []const u8,
    address: []const u8,

    pub fn init(pub_key_hex: ?[]const u8, address: ?[]const u8) MockSigner {
        return .{
            .pub_key = pub_key_hex orelse ("02" ++ "00" ** 32),
            .address = address orelse ("00" ** 20),
        };
    }

    /// Return a Signer interface backed by this MockSigner.
    pub fn signer(self: *MockSigner) Signer {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    const vtable = Signer.VTable{
        .getPublicKey = getPublicKeyImpl,
        .getAddress = getAddressImpl,
        .sign = signImpl,
    };

    fn getPublicKeyImpl(ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8 {
        const self: *MockSigner = @ptrCast(@alignCast(ctx));
        return allocator.dupe(u8, self.pub_key) catch return error.OutOfMemory;
    }

    fn getAddressImpl(ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8 {
        const self: *MockSigner = @ptrCast(@alignCast(ctx));
        return allocator.dupe(u8, self.address) catch return error.OutOfMemory;
    }

    fn signImpl(_: *anyopaque, allocator: std.mem.Allocator, _: []const u8, _: usize, _: []const u8, _: i64, _: ?u32) SignerError![]u8 {
        // Return deterministic 72-byte mock signature: DER prefix 0x30 + 70 zero bytes + sighash 0x41
        return allocator.dupe(u8, "30" ++ "00" ** 70 ++ "41") catch return error.OutOfMemory;
    }
};

// ---------------------------------------------------------------------------
// ExternalSigner — callback-based signer
// ---------------------------------------------------------------------------

/// ExternalSigner wraps callback functions as a Signer.
pub const ExternalSigner = struct {
    pub_key: []const u8,
    address: []const u8,
    sign_fn: *const fn (allocator: std.mem.Allocator, tx_hex: []const u8, input_index: usize, subscript: []const u8, satoshis: i64, sighash_type: ?u32) SignerError![]u8,

    /// Return a Signer interface backed by this ExternalSigner.
    pub fn signer(self: *ExternalSigner) Signer {
        return .{
            .ptr = @ptrCast(self),
            .vtable = &vtable,
        };
    }

    const vtable = Signer.VTable{
        .getPublicKey = getPublicKeyImpl,
        .getAddress = getAddressImpl,
        .sign = signImpl,
    };

    fn getPublicKeyImpl(ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8 {
        const self: *ExternalSigner = @ptrCast(@alignCast(ctx));
        return allocator.dupe(u8, self.pub_key) catch return error.OutOfMemory;
    }

    fn getAddressImpl(ctx: *anyopaque, allocator: std.mem.Allocator) SignerError![]u8 {
        const self: *ExternalSigner = @ptrCast(@alignCast(ctx));
        return allocator.dupe(u8, self.address) catch return error.OutOfMemory;
    }

    fn signImpl(ctx: *anyopaque, allocator: std.mem.Allocator, tx_hex: []const u8, input_index: usize, subscript: []const u8, satoshis: i64, sighash_type: ?u32) SignerError![]u8 {
        const self: *ExternalSigner = @ptrCast(@alignCast(ctx));
        // N-041: the subscript is the BIP-143 scriptCode. An empty one yields
        // a signature no OP_CHECKSIG accepts, so refuse it before calling out.
        if (subscript.len == 0) return error.EmptySubscript;
        return self.sign_fn(allocator, tx_hex, input_index, subscript, satoshis, sighash_type);
    }
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "MockSigner returns deterministic values" {
    const allocator = std.testing.allocator;
    var mock = MockSigner.init(null, null);
    var s = mock.signer();

    const pub_key = try s.getPublicKey(allocator);
    defer allocator.free(pub_key);
    try std.testing.expectEqual(@as(usize, 66), pub_key.len);
    try std.testing.expect(std.mem.startsWith(u8, pub_key, "02"));

    const sig = try s.sign(allocator, "0100000000", 0, "76a914", 1000, null);
    defer allocator.free(sig);
    try std.testing.expectEqual(@as(usize, 144), sig.len); // 72 bytes = 144 hex chars
    try std.testing.expect(std.mem.startsWith(u8, sig, "30"));
    try std.testing.expect(std.mem.endsWith(u8, sig, "41"));
}

test "LocalSigner signs and returns hex sig" {
    const allocator = std.testing.allocator;

    var key_bytes = [_]u8{0} ** 32;
    key_bytes[31] = 1;

    var local = LocalSigner.fromBytes(key_bytes) catch unreachable;
    var s = local.signer();

    const pub_key = try s.getPublicKey(allocator);
    defer allocator.free(pub_key);
    try std.testing.expectEqual(@as(usize, 66), pub_key.len);

    const address = try s.getAddress(allocator);
    defer allocator.free(address);
    try std.testing.expect(address.len > 0);

    // Build a minimal valid transaction hex to sign
    // version(4) + 1 input + txid(32) + vout(4) + scriptSig(0) + seq(4) + 1 output + satoshis(8) + script(1 byte OP_1) + locktime(4)
    const minimal_tx = "01000000" ++ // version
        "01" ++ // input count
        "1111111111111111111111111111111111111111111111111111111111111111" ++ // txid
        "00000000" ++ // vout
        "00" ++ // scriptSig len
        "ffffffff" ++ // sequence
        "01" ++ // output count
        "e803000000000000" ++ // satoshis (1000 LE)
        "01" ++ "51" ++ // script len + OP_1
        "00000000"; // locktime

    const subscript = "76a914" ++ "0000000000000000000000000000000000000000" ++ "88ac";
    const sig = try s.sign(allocator, minimal_tx, 0, subscript, 1000, null);
    defer allocator.free(sig);
    // Signature ends with sighash byte 0x41 (ALL|FORKID)
    try std.testing.expect(std.mem.endsWith(u8, sig, "41"));

    // F-1196: and it verifies, with Zig's own ECDSA, over the BIP-143 digest
    // built here by hand.
    const h = struct {
        fn hash256(comptime hex: []const u8) [32]u8 {
            var raw: [hex.len / 2]u8 = undefined;
            _ = std.fmt.hexToBytes(&raw, hex) catch unreachable;
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(&raw, &d, .{});
            std.crypto.hash.sha2.Sha256.hash(&d, &d, .{});
            return d;
        }
    };
    var pre: std.ArrayListUnmanaged(u8) = .empty;
    defer pre.deinit(allocator);
    try pre.appendSlice(allocator, &[_]u8{ 1, 0, 0, 0 }); // version
    try pre.appendSlice(allocator, &h.hash256("11" ** 32 ++ "00000000")); // hashPrevouts
    try pre.appendSlice(allocator, &h.hash256("ffffffff")); // hashSequence
    try pre.appendSlice(allocator, &([_]u8{0x11} ** 32 ++ [_]u8{0} ** 4)); // outpoint
    try pre.appendSlice(allocator, &([_]u8{ 25, 0x76, 0xa9, 0x14 } ++ [_]u8{0} ** 20 ++ [_]u8{ 0x88, 0xac })); // scriptCode
    try pre.appendSlice(allocator, &[_]u8{ 0xe8, 3, 0, 0, 0, 0, 0, 0 }); // value 1000
    try pre.appendSlice(allocator, &[_]u8{0xff} ** 4); // nSequence
    try pre.appendSlice(allocator, &h.hash256("e803000000000000" ++ "0151")); // hashOutputs
    try pre.appendSlice(allocator, &[_]u8{ 0, 0, 0, 0, 0x41, 0, 0, 0 }); // nLockTime, type
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(pre.items, &digest, .{});
    std.crypto.hash.sha2.Sha256.hash(&digest, &digest, .{});

    const Ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
    var der: [72]u8 = undefined;
    const der_bytes = try std.fmt.hexToBytes(&der, sig[0 .. sig.len - 2]);
    var sec1: [33]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sec1, pub_key);
    try (try Ecdsa.Signature.fromDer(der_bytes)).verifyPrehashed(digest, try Ecdsa.PublicKey.fromSec1(&sec1));
}

// F-040: an empty subscript (what WoC's getUtxos used to return) is the
// BIP-143 scriptCode of a signature no OP_CHECKSIG accepts, so sign must
// refuse it with EmptySubscript. Proves the refusal; the Spend.validate harm
// demo lives in packages/runar-sdk/src/__tests__/f040-woc-utxo-script.test.ts.
test "F-040 LocalSigner refuses an empty subscript" {
    const allocator = std.testing.allocator;
    var key_bytes = [_]u8{0} ** 32;
    key_bytes[31] = 1;
    var local = LocalSigner.fromBytes(key_bytes) catch unreachable;
    var s = local.signer();

    const tx = "01000000" ++ "01" ++ ("11" ** 32) ++ "00000000" ++ "00" ++ "ffffffff" ++
        "01" ++ "8403000000000000" ++ "01" ++ "51" ++ "00000000";
    if (s.sign(allocator, tx, 0, "", 1000, null)) |sig| {
        allocator.free(sig);
        return error.TestExpectedError;
    } else |err| {
        try std.testing.expectEqualStrings("EmptySubscript", @errorName(err));
    }
}

// N-041: ExternalSigner passed an empty subscript (BIP-143 scriptCode)
// straight to its callback. Proves it now refuses one with EmptySubscript
// without calling out, and still delegates a non-empty one; does not prove
// anything about what the external signer does.
var n041_external_calls: usize = 0;

fn n041ExternalSign(allocator: std.mem.Allocator, _: []const u8, _: usize, _: []const u8, _: i64, _: ?u32) SignerError![]u8 {
    n041_external_calls += 1;
    return allocator.dupe(u8, "deadbeef") catch return error.OutOfMemory;
}

test "N-041 ExternalSigner refuses an empty subscript" {
    const allocator = std.testing.allocator;
    n041_external_calls = 0;
    var ext = ExternalSigner{ .pub_key = "02aabb", .address = "addr", .sign_fn = n041ExternalSign };
    var s = ext.signer();
    if (s.sign(allocator, "00", 0, "", 1000, null)) |sig| {
        allocator.free(sig);
        return error.TestExpectedError;
    } else |err| {
        try std.testing.expectEqualStrings("EmptySubscript", @errorName(err));
    }
    try std.testing.expectEqual(@as(usize, 0), n041_external_calls);

    const sig = try s.sign(allocator, "00", 0, "51", 1000, null);
    defer allocator.free(sig);
    try std.testing.expectEqualStrings("deadbeef", sig);
    try std.testing.expectEqual(@as(usize, 1), n041_external_calls);
}
