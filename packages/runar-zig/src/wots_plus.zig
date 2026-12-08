//! RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
//! L-tree: the native-Zig counterpart of the `verifyWOTSPlus` builtin. Port
//! of packages/runar-testing/src/crypto/wots-plus.ts, checked byte for byte
//! against the RFC reference implementation (tests/vectors/wots-rfc8391/).
//!
//!   PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
//!   F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
//!   H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)
//!
//! Public key (104 bytes): pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32),
//! an address being ADRS words 0..4 (big-endian). Secret-key expansion follows
//! xmss-reference / NIST SP 800-208 (only relevant for reproducing vectors).

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const n: usize = 32;
pub const w: usize = 16;
pub const len: usize = 67;
pub const address_bytes: usize = 20;
pub const pubkey_bytes: usize = n + 2 * address_bytes + n; // 104
pub const sig_bytes: usize = len * n; // 2144

const Hash = [n]u8;

fn toByte(x: u8) [32]u8 {
    var b = [_]u8{0} ** 32;
    b[31] = x;
    return b;
}

fn adrs(prefix: []const u8, w5: u32, w6: u32, w7: u32) [32]u8 {
    var a: [32]u8 = undefined;
    @memcpy(a[0..20], prefix[0..20]);
    std.mem.writeInt(u32, a[20..24], w5, .big);
    std.mem.writeInt(u32, a[24..28], w6, .big);
    std.mem.writeInt(u32, a[28..32], w7, .big);
    return a;
}

fn prf(seed: []const u8, a: [32]u8) Hash {
    var h = Sha256.init(.{});
    h.update(&toByte(3));
    h.update(seed);
    h.update(&a);
    return h.finalResult();
}

fn xorInto(out: *Hash, a: []const u8, b: Hash) void {
    for (out, 0..) |*o, i| o.* = a[i] ^ b[i];
}

pub fn chain(x: []const u8, start: usize, steps: usize, pub_seed: []const u8, ots: []const u8, chain_index: usize) Hash {
    var tmp: Hash = x[0..n].*;
    var k = start;
    while (k < start + steps) : (k += 1) {
        const key = prf(pub_seed, adrs(ots, @intCast(chain_index), @intCast(k), 0));
        const bm = prf(pub_seed, adrs(ots, @intCast(chain_index), @intCast(k), 1));
        var masked: Hash = undefined;
        xorInto(&masked, &tmp, bm);
        var h = Sha256.init(.{});
        h.update(&toByte(0));
        h.update(&key);
        h.update(&masked);
        tmp = h.finalResult();
    }
    return tmp;
}

pub fn digits(msg: []const u8) [len]usize {
    var d: [len]usize = undefined;
    var csum: usize = 0;
    for (msg[0..n], 0..) |b, i| {
        d[2 * i] = b >> 4;
        d[2 * i + 1] = b & 15;
        csum += (w - 1 - d[2 * i]) + (w - 1 - d[2 * i + 1]);
    }
    csum <<= 4;
    d[64] = (csum >> 12) & 15;
    d[65] = (csum >> 8) & 15;
    d[66] = (csum >> 4) & 15;
    return d;
}

pub fn ltree(wots_pk: *const [sig_bytes]u8, pub_seed: []const u8, lt: []const u8) Hash {
    var nodes: [len]Hash = undefined;
    for (0..len) |i| nodes[i] = wots_pk[i * n ..][0..n].*;
    var count: usize = len;
    var height: u32 = 0;
    while (count > 1) : (height += 1) {
        var i: usize = 0;
        while (i + 1 < count) : (i += 2) {
            const idx: u32 = @intCast(i / 2);
            const key = prf(pub_seed, adrs(lt, height, idx, 0));
            const bm1 = prf(pub_seed, adrs(lt, height, idx, 1));
            const bm2 = prf(pub_seed, adrs(lt, height, idx, 2));
            var l: Hash = undefined;
            var r: Hash = undefined;
            xorInto(&l, &nodes[i], bm1);
            xorInto(&r, &nodes[i + 1], bm2);
            var h = Sha256.init(.{});
            h.update(&toByte(1));
            h.update(&key);
            h.update(&l);
            h.update(&r);
            nodes[i / 2] = h.finalResult();
        }
        if (count % 2 == 1) nodes[count / 2] = nodes[count - 1];
        count = (count + 1) / 2;
    }
    return nodes[0];
}

fn secret(sk_seed: []const u8, pub_seed: []const u8, ots: []const u8, i: usize) Hash {
    var h = Sha256.init(.{});
    h.update(&toByte(4));
    h.update(sk_seed);
    h.update(pub_seed);
    h.update(&adrs(ots, @intCast(i), 0, 0));
    return h.finalResult();
}

/// The full 2144-byte WOTS+ public key (all 67 chain ends).
pub fn pkGen(sk_seed: []const u8, pub_seed: []const u8, ots: []const u8) [sig_bytes]u8 {
    var out: [sig_bytes]u8 = undefined;
    for (0..len) |i| {
        const end = chain(&secret(sk_seed, pub_seed, ots, i), 0, w - 1, pub_seed, ots, i);
        @memcpy(out[i * n ..][0..n], &end);
    }
    return out;
}

/// The 104-byte verifyWOTSPlus public key for 32-byte seeds and 20-byte addresses.
pub fn keygen(sk_seed: []const u8, pub_seed: []const u8, ots: []const u8, lt: []const u8) [pubkey_bytes]u8 {
    // Real checks, not std.debug.assert: that is compiled out in ReleaseFast /
    // ReleaseSmall, and a short input would then read out of bounds.
    if (sk_seed.len != n or pub_seed.len != n or ots.len != address_bytes or lt.len != address_bytes)
        @panic("wots_plus.keygen: seeds must be 32 bytes and addresses 20 bytes");
    const full = pkGen(sk_seed, pub_seed, ots);
    const leaf = ltree(&full, pub_seed, lt);
    var pk: [pubkey_bytes]u8 = undefined;
    @memcpy(pk[0..32], pub_seed);
    @memcpy(pk[32..52], ots);
    @memcpy(pk[52..72], lt);
    @memcpy(pk[72..104], &leaf);
    return pk;
}

/// Sign a 32-byte digest. One-time: never sign twice with one key.
pub fn sign(msg: []const u8, sk_seed: []const u8, pub_seed: []const u8, ots: []const u8) [sig_bytes]u8 {
    if (msg.len != n or sk_seed.len != n or pub_seed.len != n or ots.len != address_bytes)
        @panic("wots_plus.sign: msg/seeds must be 32 bytes and the OTS address 20 bytes");
    const d = digits(msg);
    var out: [sig_bytes]u8 = undefined;
    for (0..len) |i| {
        const s = chain(&secret(sk_seed, pub_seed, ots, i), 0, d[i], pub_seed, ots, i);
        @memcpy(out[i * n ..][0..n], &s);
    }
    return out;
}

/// Real RFC 8391 WOTS+ verification against the XMSS leaf in `pk`.
pub fn verify(msg: []const u8, sig: []const u8, pk: []const u8) bool {
    if (msg.len != n or sig.len != sig_bytes or pk.len != pubkey_bytes) return false;
    const pub_seed = pk[0..32];
    const ots = pk[32..52];
    const lt = pk[52..72];
    const d = digits(msg);
    var full: [sig_bytes]u8 = undefined;
    for (0..len) |i| {
        const end = chain(sig[i * n ..][0..n], d[i], w - 1 - d[i], pub_seed, ots, i);
        @memcpy(full[i * n ..][0..n], &end);
    }
    const got = ltree(&full, pub_seed, lt);
    var diff: u8 = 0;
    for (got, pk[72..104]) |a, b| diff |= a ^ b;
    return diff == 0;
}
