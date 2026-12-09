//! RFC 8391 WOTS+ hybrid wallet helper. Port of
//! packages/runar-sdk/src/wots-plus-wallet.ts; the behaviour is pinned across
//! SDKs by conformance/sdk-wots-plus-wallet/.
//!
//! Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
//! (templates/post-quantum-wots-plus-wallet.json, embedded). No compiler
//! needed: the compiled artifact ships in the template.
//!
//! ONE-TIME KEYS. Each WOTS+ key (one leaf index) must sign exactly one
//! digest, ever. This helper is stateless and does NOT track used indices:
//! re-signing a spend of the same output after any change (a fee bump, a
//! different change output, a different funding input) produces a new ECDSA
//! signature, so a new digest, and a second WOTS+ signature under the same
//! key. Use a fresh index for every output, record each index once it has
//! signed, and never re-sign a changed transaction with it.

const std = @import("std");
const types = @import("sdk_types.zig");
const contract_mod = @import("sdk_contract.zig");
const signer_mod = @import("sdk_signer.zig");
const wots_plus = @import("wots_plus.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;

/// The template, byte-identical to packages/runar-sdk/templates/ (the
/// conformance generator keeps the copy in sync).
pub const TEMPLATE_JSON = @embedFile("templates/post-quantum-wots-plus-wallet.json");

pub const SIGHASH_ALL_FORKID: u8 = 0x41;

pub const WotsPlusWalletError = error{
    /// skSeed / pubSeed is not 32 bytes of hex.
    InvalidWotsPlusSeed,
    /// ecdsaPubKeyHash is not 20 bytes of hex.
    InvalidEcdsaPubKeyHash,
    /// The signer returned a signature whose sighash byte is not 0x41
    /// (SIGHASH_ALL|FORKID). Any other type leaves outputs or inputs unbound
    /// by the ECDSA signature the WOTS+ key signs.
    WrongSighashType,
    /// The signer returned something that is not hex.
    InvalidSignature,
    /// The embedded template has no `artifact` object.
    InvalidTemplate,
};

/// One WOTS+ key: leaf `index` of the XMSS tree (sk_seed, pub_seed).
/// `sk_seed` is SECRET; `pub_seed` is public.
pub const WotsPlusWalletKey = struct {
    index: u32,
    sk_seed: [32]u8,
    pub_seed: [32]u8,
    ots_address: [20]u8,
    ltree_address: [20]u8,
    /// The 104-byte verifyWOTSPlus public key, pushed when spending.
    public_key: [wots_plus.pubkey_bytes]u8,
    /// sha256(public_key): what the output's locking script commits to.
    public_key_hash: [32]u8,
};

pub const KeyOptions = struct {
    /// 32 bytes, hex.
    sk_seed: []const u8,
    /// 32 bytes, hex.
    pub_seed: []const u8,
    index: u32,
    layer: u32 = 0,
    tree: u64 = 0,
};

pub const Addresses = struct {
    ots: [20]u8,
    ltree: [20]u8,
};

/// ADRS words 0..4 (big-endian): layer, tree hi, tree lo, type, index; type 0
/// for the OTS address, 1 for the L-tree address. The u32 / u64 parameter
/// types enforce the [0, 2^32) index and 64-bit tree ranges.
pub fn wotsPlusAddresses(index: u32, layer: u32, tree: u64) Addresses {
    var ots: [20]u8 = undefined;
    std.mem.writeInt(u32, ots[0..4], layer, .big);
    std.mem.writeInt(u64, ots[4..12], tree, .big);
    std.mem.writeInt(u32, ots[12..16], 0, .big);
    std.mem.writeInt(u32, ots[16..20], index, .big);
    var lt = ots;
    std.mem.writeInt(u32, lt[12..16], 1, .big);
    return .{ .ots = ots, .ltree = lt };
}

fn seed(hex: []const u8) WotsPlusWalletError![32]u8 {
    var out: [32]u8 = undefined;
    if (hex.len != 64) return error.InvalidWotsPlusSeed;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidWotsPlusSeed;
    return out;
}

/// Derive the WOTS+ key at leaf `index` of the XMSS tree (sk_seed, pub_seed),
/// with the given layer / tree (default 0).
pub fn wotsPlusWalletKey(opts: KeyOptions) WotsPlusWalletError!WotsPlusWalletKey {
    const sk = try seed(opts.sk_seed);
    const ps = try seed(opts.pub_seed);
    const a = wotsPlusAddresses(opts.index, opts.layer, opts.tree);
    const pk = wots_plus.keygen(&sk, &ps, &a.ots, &a.ltree);
    var h: [32]u8 = undefined;
    Sha256.hash(&pk, &h, .{});
    return .{
        .index = opts.index,
        .sk_seed = sk,
        .pub_seed = ps,
        .ots_address = a.ots,
        .ltree_address = a.ltree,
        .public_key = pk,
        .public_key_hash = h,
    };
}

/// The WOTS+ signature the wallet pushes: `key` signing sha256(ecdsa_sig),
/// `ecdsa_sig` being the DER signature with its sighash byte. Spends the key:
/// see ONE-TIME KEYS above.
pub fn wotsPlusWalletSignature(key: *const WotsPlusWalletKey, ecdsa_sig: []const u8) [wots_plus.sig_bytes]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(ecdsa_sig, &digest, .{});
    return wots_plus.sign(&digest, &key.sk_seed, &key.pub_seed, &key.ots_address);
}

/// The template's compiled artifact. Caller owns it (`deinit`).
pub fn templateArtifact(allocator: std.mem.Allocator) !types.RunarArtifact {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, TEMPLATE_JSON, .{});
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidTemplate;
    const art = parsed.value.object.get("artifact") orelse return error.InvalidTemplate;
    if (art != .object) return error.InvalidTemplate;
    const json = try std.json.Stringify.valueAlloc(allocator, art, .{});
    defer allocator.free(json);
    return types.RunarArtifact.fromJson(allocator, json);
}

/// A wallet output's contract together with the artifact it borrows
/// (`RunarContract` keeps a pointer to its artifact, so the artifact lives on
/// the heap here). Use `contract` as any RunarContract: connect, deploy.
pub const WotsPlusWalletContract = struct {
    allocator: std.mem.Allocator,
    artifact: *types.RunarArtifact,
    contract: contract_mod.RunarContract,

    pub fn deinit(self: *WotsPlusWalletContract) void {
        self.contract.deinit();
        self.artifact.deinit();
        self.allocator.destroy(self.artifact);
    }
};

/// A contract for a new wallet output: the template filled with
/// hash160(ECDSA pubkey) (`ecdsa_pub_key_hash`, 20 bytes hex) and
/// sha256(WOTS+ public key). Connect a provider and signer, then deploy.
pub fn wotsPlusWalletContract(
    allocator: std.mem.Allocator,
    ecdsa_pub_key_hash: []const u8,
    key: *const WotsPlusWalletKey,
) !WotsPlusWalletContract {
    var pkh: [20]u8 = undefined;
    if (ecdsa_pub_key_hash.len != 40) return error.InvalidEcdsaPubKeyHash;
    _ = std.fmt.hexToBytes(&pkh, ecdsa_pub_key_hash) catch return error.InvalidEcdsaPubKeyHash;

    const artifact = try allocator.create(types.RunarArtifact);
    errdefer allocator.destroy(artifact);
    artifact.* = try templateArtifact(allocator);
    errdefer artifact.deinit();

    const pkh_hex = std.fmt.bytesToHex(pkh, .lower);
    const wots_hash_hex = std.fmt.bytesToHex(key.public_key_hash, .lower);
    const args = [_]types.StateValue{ .{ .bytes = &pkh_hex }, .{ .bytes = &wots_hash_hex } };
    const contract = try contract_mod.RunarContract.init(allocator, artifact, &args);
    return .{ .allocator = allocator, .artifact = artifact, .contract = contract };
}

/// Spend a wallet output. `signer` holds the ECDSA key the output commits to
/// (hash160 of its public key); `contract` must be connected to a provider
/// and a funding signer (`connect`). ECDSA-signs input 0 with
/// SIGHASH_ALL|FORKID, WOTS+-signs sha256(ecdsaSig) with `key`, and
/// broadcasts. Returns the txid (caller owns it). Spends the key: see
/// ONE-TIME KEYS above.
pub fn spendWotsPlusWallet(
    contract: *contract_mod.RunarContract,
    key: *const WotsPlusWalletKey,
    signer: signer_mod.Signer,
    options: ?types.CallOptions,
) ![]u8 {
    const allocator = contract.allocator;
    const pk_hex = std.fmt.bytesToHex(key.public_key, .lower);
    const ecdsa_pub = try signer.getPublicKey(allocator);
    defer allocator.free(ecdsa_pub);

    // spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
    // known after the ECDSA one, so it goes in as a same-length placeholder
    // and is supplied to finalize as a late argument.
    const placeholder = try allocator.alloc(u8, wots_plus.sig_bytes * 2);
    defer allocator.free(placeholder);
    @memset(placeholder, '0');
    const args = [_]types.StateValue{
        .{ .bytes = placeholder },
        .{ .bytes = &pk_hex },
        .{ .int = 0 }, // Sig placeholder
        .{ .bytes = ecdsa_pub },
    };
    var prepared = try contract.prepareCall("spend", &args, null, null, options);
    defer prepared.deinit(allocator);

    // Stateless contract (no OP_CODESEPARATOR): the scriptCode is the whole
    // locking script of the output being spent.
    const ecdsa_sig_hex = try signer.sign(
        allocator,
        prepared.tx_hex,
        0,
        prepared.contract_utxo.script,
        prepared.contract_utxo.satoshis,
        SIGHASH_ALL_FORKID,
    );
    defer allocator.free(ecdsa_sig_hex);
    if (ecdsa_sig_hex.len < 4 or ecdsa_sig_hex.len % 2 != 0) return error.InvalidSignature;
    const ecdsa_sig = try allocator.alloc(u8, ecdsa_sig_hex.len / 2);
    defer allocator.free(ecdsa_sig);
    _ = std.fmt.hexToBytes(ecdsa_sig, ecdsa_sig_hex) catch return error.InvalidSignature;
    if (ecdsa_sig[ecdsa_sig.len - 1] != SIGHASH_ALL_FORKID) return error.WrongSighashType;

    const wsig_hex = std.fmt.bytesToHex(wotsPlusWalletSignature(key, ecdsa_sig), .lower);
    const sigs = [_][]const u8{ecdsa_sig_hex};
    const late = [_]contract_mod.LateArg{.{ .index = 0, .hex = &wsig_hex }};
    return contract.finalizeCallWithLateArgs(&prepared, &sigs, &late, null);
}
