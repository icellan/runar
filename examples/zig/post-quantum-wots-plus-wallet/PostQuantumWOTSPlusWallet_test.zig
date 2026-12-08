const std = @import("std");
const root = @import("../examples_test.zig");
const runar = @import("runar");
const PostQuantumWOTSPlusWallet = @import("PostQuantumWOTSPlusWallet.runar.zig").PostQuantumWOTSPlusWallet;

fn contractPath(comptime basename: []const u8) []const u8 {
    return "post-quantum-wots-plus-wallet/" ++ basename;
}

test "compile-check PostQuantumWOTSPlusWallet.runar.zig" {
    const basename = "PostQuantumWOTSPlusWallet.runar.zig";
    try root.runar.compileCheckSource(std.testing.allocator, @embedFile(basename), basename);
    try root.runar.compileCheckFile(std.testing.allocator, contractPath(basename));
}

/// OTS address type 0 / L-tree address type 1, leaf 3 (ADRS words 0..4).
pub const ots_address = [_]u8{0} ** 19 ++ [_]u8{3};
pub const ltree_address = [_]u8{0} ** 15 ++ [_]u8{1} ++ [_]u8{0} ** 3 ++ [_]u8{3};
pub const sk_seed = [_]u8{0x42} ** 32;
pub const pub_seed = [_]u8{0x13} ** 32;

test "PostQuantumWOTSPlusWallet spend accepts real ECDSA and RFC 8391 WOTS+ authorization" {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const wots_pub_key = runar.testing.wotsPlusKeygen(&sk_seed, &pub_seed, &ots_address, &ltree_address);
    const wots_sig = runar.testing.wotsPlusSign(runar.sha256(ecdsa_sig), &sk_seed, &pub_seed, &ots_address);
    const contract = PostQuantumWOTSPlusWallet.init(runar.hash160(runar.ALICE.pubKey), runar.sha256(&wots_pub_key));
    contract.spend(&wots_sig, &wots_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

test "PostQuantumWOTSPlusWallet rejects invalid WOTS+ authorization through the real contract" {
    try root.expectAssertFailure("post-quantum-wots-plus-wallet-invalid-proof");
    try root.expectAssertFailure("post-quantum-wots-plus-wallet-wrong-digest");
}
