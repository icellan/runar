//! Signed-broadcast wire protocol for overlay apps. Byte-compatible with
//! the TypeScript reference in `packages/runar-sdk/src/envelope.ts`.
//!
//! Three primitives:
//!   - `canonicalJson` — RFC 8785 / JCS serializer.
//!   - `signEnvelope` — wrap data + nonce + expiresAt, sha256, sign-via-callback.
//!   - `verifyEnvelope` — six-reason rejection ladder.

const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;
const Ecdsa = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
const envelope_sign = @import("sdk_envelope_sign.zig");
const der_mod = @import("sdk_der.zig");

// ---------------------------------------------------------------------------
// Value tree — minimal JSON-shaped value used by the canonical serializer.
// Mirrors TypeScript `unknown` / Go `any` / Python `dict | list | primitive`.
// ---------------------------------------------------------------------------

pub const Value = union(enum) {
    Null,
    Bool: bool,
    Int: i64,
    Float: f64,
    String: []const u8,
    Array: []const Value,
    Object: []const KeyValue,

    pub const KeyValue = struct {
        key: []const u8,
        value: Value,
    };
};

// ---------------------------------------------------------------------------
// canonicalJson
// ---------------------------------------------------------------------------

pub const CanonicalError = error{ NonFiniteNumber, OutOfMemory, LoneSurrogate, InvalidUtf8, DuplicateObjectKey, NestingTooDeep, StringTooLarge, OutputTooLarge, UnsafeInteger };

/// Bounds the nesting `canonicalJson` will EMIT: the number of containers
/// enclosing a value, 1-based, outermost = 1. 100 is accepted, 101 is rejected.
///
/// Deliberately the same number `verifyEnvelope` enforces on the parse side
/// (`MAX_ENVELOPE_PAYLOAD_DEPTH`) — if emit allowed more than parse, this tier
/// could produce a legal, correctly-signed envelope another tier is physically
/// unable to read. It is NOT the compiler's IR nesting bound (512): that
/// serves the `--ir` loader, which reads a trusted local file rather than
/// unauthenticated wire input. R-260.
///
/// `canonicalJson`'s byte guards reuse the envelope caps rather than restating
/// the numbers, so emit and parse cannot drift apart: a single string field is
/// bounded by `MAX_ENVELOPE_FIELD_BYTES` (4 MiB) and the finished document by
/// `MAX_ENVELOPE_PAYLOAD_BYTES` (16 MiB).
pub const MAX_WIRE_NESTING: usize = 100;

/// Serialize `value` to RFC 8785 / JCS canonical JSON. Caller owns result.
/// An integer outside -(2^53-1)..2^53-1 is error.UnsafeInteger: pass a larger
/// value as a string (F-0056).
pub fn canonicalJson(allocator: std.mem.Allocator, value: Value) ![]u8 {
    var buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer buf.deinit(allocator);
    try canonicalAppend(allocator, &buf, value, 1);
    // G3: total output guard, on the finished buffer.
    if (buf.items.len > MAX_ENVELOPE_PAYLOAD_BYTES) return error.OutputTooLarge;
    if (hasUnsafeIntegerToken(buf.items)) return error.UnsafeInteger;
    return buf.toOwnedSlice(allocator);
}

/// Does JSON text hold an integer token outside -(2^53-1)..2^53-1 (I-JSON, RFC
/// 7493 section 2.2)? An integer token is an optional '-' and digits, with no
/// fraction and no exponent; digits inside a string do not count. The text must
/// be valid JSON. F-0056.
fn hasUnsafeIntegerToken(text: []const u8) bool {
    const max_safe = "9007199254740991";
    var i: usize = 0;
    while (i < text.len) {
        switch (text[i]) {
            '"' => {
                i += 1;
                while (i < text.len and text[i] != '"') {
                    i += if (text[i] == '\\') 2 else 1;
                }
                i += 1;
            },
            '-', '0'...'9' => {
                if (text[i] == '-') i += 1;
                const start = i;
                while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
                const end = i;
                while (i < text.len and std.mem.indexOfScalar(u8, "0123456789+-.eE", text[i]) != null) i += 1;
                // A fraction or an exponent: not an integer token.
                if (i > end) continue;
                const digits = text[start..end];
                if (digits.len > max_safe.len) return true;
                if (digits.len == max_safe.len and std.mem.order(u8, digits, max_safe) == .gt) return true;
            },
            else => i += 1,
        }
    }
    return false;
}

/// `depth` is the 1-based nesting level of the container being written
/// (outermost = 1); scalars ignore it.
fn canonicalAppend(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), value: Value, depth: usize) !void {
    switch (value) {
        .Null => try out.appendSlice(allocator, "null"),
        .Bool => |b| try out.appendSlice(allocator, if (b) "true" else "false"),
        .Int => |i| {
            var tmp: [32]u8 = undefined;
            const s = try std.fmt.bufPrint(&tmp, "{d}", .{i});
            try out.appendSlice(allocator, s);
        },
        .Float => |f| {
            if (std.math.isNan(f) or std.math.isInf(f)) return error.NonFiniteNumber;
            try appendEcma262Double(allocator, out, f);
        },
        .String => |s| try appendJsonString(allocator, out, s),
        .Array => |arr| {
            // G1: depth guard on entry to the container, before children.
            if (depth > MAX_WIRE_NESTING) return error.NestingTooDeep;
            try out.append(allocator, '[');
            for (arr, 0..) |e, i| {
                if (i > 0) try out.append(allocator, ',');
                try canonicalAppend(allocator, out, e, depth + 1);
            }
            try out.append(allocator, ']');
        },
        .Object => |kvs| {
            // G1: depth guard on entry to the container, before children.
            if (depth > MAX_WIRE_NESTING) return error.NestingTooDeep;
            // Sort keys by UTF-16 code-unit order (RFC 8785 / ES spec). Zig
            // strings are UTF-8, so we transcode each key to UTF-16LE once,
            // then compare those buffers by code unit. Byte-compare on the
            // raw UTF-8 diverges for astral-plane characters (audit D1):
            //   "\u{1F600}" → UTF-8 0xF0 0x9F 0x98 0x80  (4 bytes, 0xF0…)
            //                UTF-16  0xD83D 0xDE00      (surrogate pair)
            //   "\u{E000}"  → UTF-8 0xEE 0x80 0x80      (3 bytes, 0xEE…)
            //                UTF-16  0xE000             (BMP)
            // Byte-order puts U+E000 first; UTF-16 order puts U+1F600 first
            // because the high surrogate 0xD83D < 0xE000.
            const utf16_keys = try allocator.alloc([]u16, kvs.len);
            // Only the first `transcoded` slots hold a real allocation; the
            // rest are undefined until written, so a key that fails to
            // transcode must not have the slots behind it freed (F-0009).
            var transcoded: usize = 0;
            defer {
                for (utf16_keys[0..transcoded]) |k| allocator.free(k);
                allocator.free(utf16_keys);
            }
            for (kvs, 0..) |kv, i| {
                utf16_keys[i] = try std.unicode.utf8ToUtf16LeAlloc(allocator, kv.key);
                transcoded = i + 1;
            }
            const indices = try allocator.alloc(usize, kvs.len);
            defer allocator.free(indices);
            for (0..kvs.len) |i| indices[i] = i;
            std.mem.sort(usize, indices, utf16_keys, struct {
                fn lessThan(ctx: []const []u16, a: usize, b: usize) bool {
                    return utf16Less(ctx[a], ctx[b]);
                }
            }.lessThan);
            // Reject duplicate keys (audit D3 / RFC 8785 §3.2.3). Two keys
            // are duplicates iff their UTF-16 code-unit sequences are equal;
            // post-sort adjacency check is sufficient.
            var di: usize = 1;
            while (di < indices.len) : (di += 1) {
                const prev = utf16_keys[indices[di - 1]];
                const cur = utf16_keys[indices[di]];
                if (std.mem.eql(u16, prev, cur)) return error.DuplicateObjectKey;
            }
            try out.append(allocator, '{');
            for (indices, 0..) |idx, i| {
                if (i > 0) try out.append(allocator, ',');
                try appendJsonString(allocator, out, kvs[idx].key);
                try out.append(allocator, ':');
                try canonicalAppend(allocator, out, kvs[idx].value, depth + 1);
            }
            try out.append(allocator, '}');
        },
    }
}

fn appendJsonString(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), s: []const u8) !void {
    // G2: string-byte guard on the RAW input, before escaping, so the bound is
    // about the caller's data rather than about how much the escaper inflated
    // it. Object KEYS route through here too, so an oversized key is rejected
    // the same way an oversized value is.
    if (s.len > MAX_ENVELOPE_FIELD_BYTES) return error.StringTooLarge;
    try out.append(allocator, '"');
    var i: usize = 0;
    while (i < s.len) {
        const b0 = s[i];
        // ASCII fast path.
        if (b0 < 0x80) {
            switch (b0) {
                '"' => try out.appendSlice(allocator, "\\\""),
                '\\' => try out.appendSlice(allocator, "\\\\"),
                0x08 => try out.appendSlice(allocator, "\\b"),
                0x0C => try out.appendSlice(allocator, "\\f"),
                '\n' => try out.appendSlice(allocator, "\\n"),
                '\r' => try out.appendSlice(allocator, "\\r"),
                '\t' => try out.appendSlice(allocator, "\\t"),
                else => {
                    if (b0 < 0x20) {
                        var tmp: [8]u8 = undefined;
                        const fmt = try std.fmt.bufPrint(&tmp, "\\u{x:0>4}", .{b0});
                        try out.appendSlice(allocator, fmt);
                    } else {
                        try out.append(allocator, b0);
                    }
                },
            }
            i += 1;
            continue;
        }
        // Multi-byte UTF-8 — validate well-formedness and reject the
        // 0xED, 0xA0..0xBF, 0x80..0xBF surrogate range (RFC 8785 §3.2.2.2
        // / audit D6). For valid multi-byte sequences, emit verbatim.
        if (b0 < 0xC2) return error.InvalidUtf8;
        const size: usize = if (b0 < 0xE0) 2 else if (b0 < 0xF0) 3 else if (b0 < 0xF5) 4 else return error.InvalidUtf8;
        if (i + size > s.len) return error.InvalidUtf8;
        // Validate continuation bytes.
        var j: usize = 1;
        while (j < size) : (j += 1) {
            if (s[i + j] & 0xC0 != 0x80) return error.InvalidUtf8;
        }
        // F-0247: the second byte's range is restricted after E0 (no
        // overlong form below U+0800), F0 (none below U+10000) and F4
        // (nothing above U+10FFFF); F5..FF never lead (Unicode table 3-7).
        // These used to be emitted verbatim, so the signed bytes were
        // ill-formed UTF-8 that every UTF-16 tier refuses.
        if (b0 == 0xE0 and s[i + 1] < 0xA0) return error.InvalidUtf8;
        if (b0 == 0xF0 and s[i + 1] < 0x90) return error.InvalidUtf8;
        if (b0 == 0xF4 and s[i + 1] > 0x8F) return error.InvalidUtf8;
        // Surrogate detection: only possible for the 3-byte form starting
        // with 0xED, 0xA0..0xBF.
        if (size == 3 and b0 == 0xED and s[i + 1] >= 0xA0 and s[i + 1] <= 0xBF) {
            return error.LoneSurrogate;
        }
        try out.appendSlice(allocator, s[i .. i + size]);
        i += size;
    }
    try out.append(allocator, '"');
}

/// Append a finite f64 per ECMA-262 §6.1.6.1.13 Number::toString. Output is
/// byte-identical to JS `String(x)` / `JSON.stringify(x)` for any finite x.
/// Zig's stdlib {d}/{e} formatters diverge (audit D5), so we re-derive the
/// shortest digit string and decimal exponent from the surface form and
/// re-emit per the spec rules. Also fixes the @intFromFloat(1e21) overflow
/// panic in the old impl.
fn appendEcma262Double(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), x: f64) !void {
    if (x == 0.0) {
        try out.append(allocator, '0');
        return;
    }
    if (x < 0.0) {
        try out.append(allocator, '-');
        try appendEcma262Double(allocator, out, -x);
        return;
    }
    // Render with Zig's "shortest" decimal/scientific formatter (Ryu-style),
    // then re-parse. We use {e} which always gives "d.dddde±NN" form for
    // any non-zero positive finite double, which is straightforward to
    // tokenise and round-trip.
    var tmp: [64]u8 = undefined;
    const s = try std.fmt.bufPrint(&tmp, "{e}", .{x});
    // Parse: <int_part>[.<frac_part>]e<sign><exp_digits>
    var e_pos: ?usize = null;
    for (s, 0..) |c, idx| {
        if (c == 'e' or c == 'E') {
            e_pos = idx;
            break;
        }
    }
    const mantissa = if (e_pos) |p| s[0..p] else s;
    const exp_part: i32 = if (e_pos) |p| blk: {
        const exp_slice = s[p + 1 ..];
        break :blk std.fmt.parseInt(i32, exp_slice, 10) catch 0;
    } else 0;
    var dot_pos: ?usize = null;
    for (mantissa, 0..) |c, idx| {
        if (c == '.') {
            dot_pos = idx;
            break;
        }
    }
    const int_part: []const u8 = if (dot_pos) |p| mantissa[0..p] else mantissa;
    const frac_part: []const u8 = if (dot_pos) |p| mantissa[p + 1 ..] else "";
    // Concatenate digits, strip leading and trailing zeros.
    var digits_buf: [128]u8 = undefined;
    var dn: usize = 0;
    for (int_part) |c| {
        digits_buf[dn] = c;
        dn += 1;
    }
    for (frac_part) |c| {
        digits_buf[dn] = c;
        dn += 1;
    }
    var leading_zeros: usize = 0;
    while (leading_zeros < dn and digits_buf[leading_zeros] == '0') {
        leading_zeros += 1;
    }
    var end: usize = dn;
    while (end > leading_zeros and digits_buf[end - 1] == '0') {
        end -= 1;
    }
    if (end <= leading_zeros) {
        try out.append(allocator, '0');
        return;
    }
    const digits: []const u8 = digits_buf[leading_zeros..end];
    const s_len: i32 = @intCast(digits.len);
    const k: i32 = @as(i32, @intCast(int_part.len)) - @as(i32, @intCast(leading_zeros)) + exp_part;
    // ECMA-262 cases.
    if (k >= s_len and k <= 21) {
        try out.appendSlice(allocator, digits);
        var z: i32 = k - s_len;
        while (z > 0) : (z -= 1) try out.append(allocator, '0');
        return;
    }
    if (k > 0 and k <= 21) {
        const ku: usize = @intCast(k);
        try out.appendSlice(allocator, digits[0..ku]);
        try out.append(allocator, '.');
        try out.appendSlice(allocator, digits[ku..]);
        return;
    }
    if (k > -6 and k <= 0) {
        try out.appendSlice(allocator, "0.");
        var z: i32 = -k;
        while (z > 0) : (z -= 1) try out.append(allocator, '0');
        try out.appendSlice(allocator, digits);
        return;
    }
    // Scientific notation.
    if (s_len == 1) {
        try out.appendSlice(allocator, digits);
    } else {
        try out.appendSlice(allocator, digits[0..1]);
        try out.append(allocator, '.');
        try out.appendSlice(allocator, digits[1..]);
    }
    const exp = k - 1;
    var ebuf: [16]u8 = undefined;
    const estr = if (exp < 0)
        try std.fmt.bufPrint(&ebuf, "e-{d}", .{-exp})
    else
        try std.fmt.bufPrint(&ebuf, "e+{d}", .{exp});
    try out.appendSlice(allocator, estr);
}

/// Compare two strings that have already been transcoded to UTF-16LE code
/// units. Lexicographic, code-unit-by-code-unit — matches JS native string
/// comparison and the TS reference (`packages/runar-ir-schema/src/canonical-json.ts`).
fn utf16Less(a: []const u16, b: []const u16) bool {
    var i: usize = 0;
    while (i < a.len and i < b.len) : (i += 1) {
        if (a[i] != b[i]) return a[i] < b[i];
    }
    return a.len < b.len;
}

// ---------------------------------------------------------------------------
// SignedEnvelope
// ---------------------------------------------------------------------------

pub const SignedEnvelope = struct {
    payload: []const u8,
    sig: []const u8, // DER hex
    pubkey: []const u8, // 66-char compressed hex
    nonce: i64,
    expiresAt: i64,

    pub fn deinit(self: SignedEnvelope, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        allocator.free(self.sig);
        allocator.free(self.pubkey);
    }
};

/// Signer callback: receives a 32-byte digest, returns owned DER signature
/// bytes. Caller's responsibility to free the result.
pub const SignFn = *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, digest: [32]u8) anyerror![]u8;

pub const SignEnvelopeOpts = struct {
    data: []const Value.KeyValue,
    /// Function pointer + opaque context.
    sign_fn: SignFn,
    sign_ctx: *anyopaque,
    /// 66-char compressed hex pubkey of the signer. Caller-owned; envelope
    /// will copy.
    pubkey_hex: []const u8,
    ttl_ms: i64 = 30_000,
    /// Wall-clock ms used as the nonce. Required (Zig 0.16 std.time has no
    /// `milliTimestamp`; the caller is expected to supply its own clock).
    now_ms: i64,
};

pub fn signEnvelope(allocator: std.mem.Allocator, opts: SignEnvelopeOpts) !SignedEnvelope {
    const nonce: i64 = opts.now_ms;
    const expires_at = nonce + opts.ttl_ms;

    // Build merged object: caller's data + nonce + expiresAt.
    var merged: std.ArrayListUnmanaged(Value.KeyValue) = .empty;
    defer merged.deinit(allocator);
    try merged.appendSlice(allocator, opts.data);
    try merged.append(allocator, .{ .key = "nonce", .value = .{ .Int = nonce } });
    try merged.append(allocator, .{ .key = "expiresAt", .value = .{ .Int = expires_at } });

    const payload = try canonicalJson(allocator, .{ .Object = merged.items });
    errdefer allocator.free(payload);

    var digest: [32]u8 = undefined;
    Sha256.hash(payload, &digest, .{});

    const sig_bytes = try opts.sign_fn(opts.sign_ctx, allocator, digest);
    defer allocator.free(sig_bytes);

    const sig_hex = try bytesToHex(allocator, sig_bytes);
    errdefer allocator.free(sig_hex);

    const pubkey_copy = try allocator.dupe(u8, opts.pubkey_hex);

    return SignedEnvelope{
        .payload = payload,
        .sig = sig_hex,
        .pubkey = pubkey_copy,
        .nonce = nonce,
        .expiresAt = expires_at,
    };
}

pub const SignEnvelopeWithKeyOpts = struct {
    data: []const Value.KeyValue,
    /// 32-byte big-endian secp256k1 private key.
    private_key: [32]u8,
    ttl_ms: i64 = 30_000,
    /// Wall-clock ms used as the nonce (see SignEnvelopeOpts.now_ms).
    now_ms: i64,
};

/// Convenience: sign an envelope directly from a private key using canonical
/// RFC 6979 deterministic ECDSA whose nonce HMAC uses PLAIN SHA-256 (GAP-064).
/// This is the cross-tier-correct signing path for overlay apps — it produces
/// byte-identical signatures to the other six Rúnar SDKs, unlike a `sign_fn`
/// routed through bsvz (SHA-256d nonce) or Zig stdlib's additional-randomness
/// ECDSA. The compressed pubkey is derived from the key.
pub fn signEnvelopeWithKey(allocator: std.mem.Allocator, opts: SignEnvelopeWithKeyOpts) !SignedEnvelope {
    const nonce: i64 = opts.now_ms;
    const expires_at = nonce + opts.ttl_ms;

    var merged: std.ArrayListUnmanaged(Value.KeyValue) = .empty;
    defer merged.deinit(allocator);
    try merged.appendSlice(allocator, opts.data);
    try merged.append(allocator, .{ .key = "nonce", .value = .{ .Int = nonce } });
    try merged.append(allocator, .{ .key = "expiresAt", .value = .{ .Int = expires_at } });

    const payload = try canonicalJson(allocator, .{ .Object = merged.items });
    errdefer allocator.free(payload);

    var digest: [32]u8 = undefined;
    Sha256.hash(payload, &digest, .{});

    var der_buf: [72]u8 = undefined;
    const der = try envelope_sign.signDigestLowSDer(opts.private_key, digest, &der_buf);
    const sig_hex = try bytesToHex(allocator, der);
    errdefer allocator.free(sig_hex);

    // Derive compressed pubkey hex from the private key. Note:
    // KeyPair.generateDeterministic derives a key FROM a seed (it is NOT the
    // private key), so we build the key pair directly from the secret scalar.
    const secret = try Ecdsa.SecretKey.fromBytes(opts.private_key);
    const kp = try Ecdsa.KeyPair.fromSecretKey(secret);
    const compressed = kp.public_key.toCompressedSec1();
    const pubkey_copy = try bytesToHex(allocator, &compressed);

    return SignedEnvelope{
        .payload = payload,
        .sig = sig_hex,
        .pubkey = pubkey_copy,
        .nonce = nonce,
        .expiresAt = expires_at,
    };
}

// ---------------------------------------------------------------------------
// Verify
// ---------------------------------------------------------------------------

pub const VerifyEnvelopeReason = enum {
    missing_fields,
    expired,
    bad_json,
    envelope_mismatch,
    bad_sig,
    pubkey_not_allowed,
    /// Mirrors the TS 'too-large' reason. Returned BEFORE any JSON parse /
    /// ECDSA verify work when an envelope string field exceeds its
    /// InputLimits cap (DoS-bound). BUG-008 follow-up.
    too_large,

    pub fn wire(self: VerifyEnvelopeReason) []const u8 {
        return switch (self) {
            .missing_fields => "missing-fields",
            .expired => "expired",
            .bad_json => "bad-json",
            .envelope_mismatch => "envelope-mismatch",
            .bad_sig => "bad-sig",
            .pubkey_not_allowed => "pubkey-not-allowed",
            .too_large => "too-large",
        };
    }
};

/// Envelope DoS-bound caps. Mirror InputLimits.{MAX_IR_BYTES,
/// MAX_STRING_BYTES} from the TS schema package. BUG-008 follow-up.
pub const MAX_ENVELOPE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ENVELOPE_FIELD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum payload nesting `verifyEnvelope` will parse: the number of containers
/// enclosing a value, 1-based, outermost = 1. 100 is accepted, 101 is rejected.
/// R-260.
///
/// Without an explicit bound the limit was whatever each tier's stock JSON library
/// imposed, and those differ. Measured on ONE envelope, payload
/// {"deep":<N-deep array>,...}: ruby flipped to bad-json at total depth 101
/// (JSON.parse default max_nesting: 100) and rust at 128 (serde_json
/// RECURSION_LIMIT); ts, go, python and zig accepted every depth probed (zig's
/// iterative scanner took 100001 without complaint); and java threw
/// StackOverflowError straight OUT of verify -- its hand-written parser is
/// recursive with no cap and verify catches Exception, not Error -- at ~5000 deep
/// on a default JVM stack and ~1000 deep under -Xss512k, i.e. a contract escape on
/// unauthenticated input whose threshold was a JVM launch flag rather than a
/// protocol property.
///
/// 100 is Ruby's native JSON.parse default EXACTLY and sits 27 below rust's 127,
/// so no tier has to hand-roll or reconfigure its parser to stay inside it. It is
/// also far above what the wire needs: the deepest of the 211 checked-in
/// conformance artifacts is depth 15 and conformance/sdk-envelope/fixtures.json
/// tops out at 6. The number is deliberately the SAME as canonicalJson's emit-side
/// bound: if parse were the smaller of the two, a tier could emit a legal,
/// correctly-signed envelope that another tier is physically unable to parse.
///
/// The guard runs on the payload TEXT, immediately before the stock parser, and is
/// a flat non-recursive bracket scan so the guard itself cannot overflow.
pub const MAX_ENVELOPE_PAYLOAD_DEPTH: usize = 100;

/// Does the payload text nest deeper than MAX_ENVELOPE_PAYLOAD_DEPTH?
///
/// Counts the maximum number of simultaneously-open {/[ containers, skipping
/// anything inside a JSON string (so a value of "[[[[..." is not nesting). The
/// scan is FLAT -- no recursion -- which is the point: a guard that recursed
/// would overflow on exactly the input it exists to reject. It bails out the
/// instant the bound is passed, so a 200 KB bracket bomb costs a few hundred
/// bytes of scanning.
///
/// This does not validate JSON; malformed input still falls through to the real
/// parser and its own bad-json rejection.
fn payloadExceedsMaxDepth(payload: []const u8) bool {
    var depth: usize = 0;
    var in_string = false;
    var escaped = false;
    for (payload) |b| {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (b == '\\') {
                escaped = true;
            } else if (b == '"') {
                in_string = false;
            }
            continue;
        }
        switch (b) {
            '"' => in_string = true,
            '{', '[' => {
                depth += 1;
                if (depth > MAX_ENVELOPE_PAYLOAD_DEPTH) return true;
            },
            '}', ']' => {
                if (depth > 0) depth -= 1;
            },
            else => {},
        }
    }
    return false;
}

pub const VerifyEnvelopeOpts = struct {
    envelope: *const SignedEnvelope,
    expected_keys: ?[]const []const u8 = null,
    clock_skew_ms: i64 = 5_000,
    /// Wall-clock ms used to check expiry. Required (Zig 0.16 std.time
    /// has no `milliTimestamp`; the caller is expected to supply its
    /// own clock).
    now_ms: i64,
};

pub const VerifyEnvelopeResult = struct {
    ok: bool,
    reason: ?VerifyEnvelopeReason = null,
    /// Parsed payload JSON object. Caller owns the underlying memory when
    /// non-null; call `parsed.deinit()` to free.
    parsed: ?std.json.Parsed(std.json.Value) = null,

    pub fn deinit(self: *VerifyEnvelopeResult) void {
        if (self.parsed) |*p| p.deinit();
    }
};

pub fn verifyEnvelope(allocator: std.mem.Allocator, opts: VerifyEnvelopeOpts) !VerifyEnvelopeResult {
    const env = opts.envelope;

    // 0. DoS-bound size guard. Reject envelopes whose string fields exceed
    //    their InputLimits cap BEFORE running JSON parse, hashing, or
    //    ECDSA verify -- those operations are linear in input size and a
    //    pathological 100 MB payload would otherwise pin the worker.
    //    Mirrors the TS 'too-large' rejection at sdk/envelope.ts:104.
    //    BUG-008 follow-up.
    if (env.payload.len > MAX_ENVELOPE_PAYLOAD_BYTES
        or env.sig.len > MAX_ENVELOPE_FIELD_BYTES
        or env.pubkey.len > MAX_ENVELOPE_FIELD_BYTES)
    {
        return .{ .ok = false, .reason = .too_large };
    }

    // 1. Field presence + types.
    if (env.payload.len == 0 or env.sig.len == 0 or env.pubkey.len == 0
        or env.nonce == 0 or env.expiresAt == 0)
    {
        return .{ .ok = false, .reason = .missing_fields };
    }

    const now: i64 = opts.now_ms;

    // 2. Expiry.
    if (env.expiresAt < now - opts.clock_skew_ms) {
        return .{ .ok = false, .reason = .expired };
    }

    // 3. Parse payload.
    //
    // R-260: bound nesting on the TEXT, before std.json, so the answer does not
    // depend on this tier's scanner being iterative (it accepted 100001 levels
    // without complaint). Same bound and same reason in all seven tiers.
    if (payloadExceedsMaxDepth(env.payload)) {
        return .{ .ok = false, .reason = .bad_json };
    }
    // R2-DUPKEY: a duplicate key in any payload object (compared after
    // unescaping) is bad-json. std.json's default already refuses it with
    // error.DuplicateField; spelled out so a future default cannot move it.
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, env.payload, .{
        .duplicate_field_behavior = .@"error",
    }) catch {
        return .{ .ok = false, .reason = .bad_json };
    };
    errdefer parsed.deinit();
    switch (parsed.value) {
        .object => {},
        else => {
            parsed.deinit();
            return .{ .ok = false, .reason = .bad_json };
        },
    }

    // 4. Inner nonce / expiresAt must match outer fields. F-0056: no integer
    // anywhere in the payload may lie outside -(2^53-1)..2^53-1, where
    // TypeScript reads a rounded value and the other tiers the exact one.
    const obj = parsed.value.object;
    const inner_nonce = readI64(obj.get("nonce"));
    const inner_expires = readI64(obj.get("expiresAt"));
    if (hasUnsafeIntegerToken(env.payload) or inner_nonce == null or inner_expires == null
        or inner_nonce.? != env.nonce or inner_expires.? != env.expiresAt)
    {
        return .{ .ok = false, .reason = .envelope_mismatch, .parsed = parsed };
    }

    // 5. ECDSA verify (raw, single sha256).
    var digest: [32]u8 = undefined;
    Sha256.hash(env.payload, &digest, .{});

    const sig_bytes = hexToBytes(allocator, env.sig) catch {
        return .{ .ok = false, .reason = .bad_sig, .parsed = parsed };
    };
    defer allocator.free(sig_bytes);
    const pk_bytes = hexToBytes(allocator, env.pubkey) catch {
        return .{ .ok = false, .reason = .bad_sig, .parsed = parsed };
    };
    defer allocator.free(pk_bytes);

    const verified = verifyRawEcdsa(digest, sig_bytes, pk_bytes) catch false;
    if (!verified) {
        return .{ .ok = false, .reason = .bad_sig, .parsed = parsed };
    }

    // 6. Allowlist.
    if (opts.expected_keys) |keys| {
        var found = false;
        for (keys) |k| {
            if (std.mem.eql(u8, k, env.pubkey)) {
                found = true;
                break;
            }
        }
        if (!found) {
            return .{ .ok = false, .reason = .pubkey_not_allowed, .parsed = parsed };
        }
    }

    return .{ .ok = true, .parsed = parsed };
}

/// GK-BUG-009: the inner nonce / expiresAt must be a JSON INTEGER TOKEN. std.json gives `.integer` for exactly that, `.float` for any
/// '.' / exponent token and `.number_string` past i64 — so only `.integer`
/// qualifies. The old `.float => @intFromFloat(f)` arm accepted 1.0 / 1.5 as 1
/// and, for a float outside i64 (1e20), PANICKED (UB in ReleaseFast) on an
/// envelope whose signature had not been checked yet.
fn readI64(value: ?std.json.Value) ?i64 {
    if (value) |v| switch (v) {
        .integer => |i| return i,
        else => return null,
    };
    return null;
}

fn verifyRawEcdsa(digest: [32]u8, der_sig: []const u8, sec1_pubkey: []const u8) !bool {
    const pub_key = Ecdsa.PublicKey.fromSec1(sec1_pubkey) catch return false;
    // F-242: one signature, one byte string — strict DER before parsing.
    if (!der_mod.isStrictDerSignature(der_sig)) return false;
    const sig = Ecdsa.Signature.fromDer(der_sig) catch return false;
    sig.verifyPrehashed(digest, pub_key) catch return false;
    return true;
}

/// Verify a DER-encoded secp256k1 ECDSA signature over a 32-byte prehash
/// digest (e.g. the BIP-143 sighash) under a SEC1 public key. Exposed for the
/// cross-tier BIP-143 interop test (conformance/sdk-bip143/), which verifies a
/// TS-produced transaction signature against this tier's recomputed digest.
pub fn verifyDigestDer(digest: [32]u8, der_sig: []const u8, sec1_pubkey: []const u8) bool {
    return verifyRawEcdsa(digest, der_sig, sec1_pubkey) catch false;
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

pub fn bytesToHex(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, bytes.len * 2);
    const hex = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex[(b >> 4) & 0xf];
        out[i * 2 + 1] = hex[b & 0xf];
    }
    return out;
}

pub fn hexToBytes(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len % 2 != 0) return error.InvalidHexLength;
    const out = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(out);
    var i: usize = 0;
    while (i < hex.len) : (i += 2) {
        const hi = try nibble(hex[i]);
        const lo = try nibble(hex[i + 1]);
        out[i / 2] = (hi << 4) | lo;
    }
    return out;
}

fn nibble(c: u8) !u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => error.InvalidHexChar,
    };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn alicePriv() [32]u8 {
    var b: [32]u8 = std.mem.zeroes([32]u8);
    b[31] = 1;
    return b;
}

fn bobPriv() [32]u8 {
    var b: [32]u8 = std.mem.zeroes([32]u8);
    b[31] = 2;
    return b;
}

const TestSigner = struct {
    priv_bytes: [32]u8,

    fn signCallback(ctx: *anyopaque, allocator: std.mem.Allocator, digest: [32]u8) anyerror![]u8 {
        const self: *TestSigner = @ptrCast(@alignCast(ctx));
        const kp = try Ecdsa.KeyPair.generateDeterministic(self.priv_bytes);
        const sig = try kp.signPrehashed(digest, null);
        var der_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const der = sig.toDer(&der_buf);
        return allocator.dupe(u8, der);
    }
};

fn signerForFn(priv: [32]u8) struct { ctx: TestSigner, pubkey_hex: [66]u8 } {
    const kp = Ecdsa.KeyPair.generateDeterministic(priv) catch unreachable;
    const compressed = kp.public_key.toCompressedSec1();
    var hex: [66]u8 = undefined;
    const hex_chars = "0123456789abcdef";
    for (compressed, 0..) |b, i| {
        hex[i * 2] = hex_chars[(b >> 4) & 0xf];
        hex[i * 2 + 1] = hex_chars[b & 0xf];
    }
    return .{ .ctx = .{ .priv_bytes = priv }, .pubkey_hex = hex };
}

test "canonicalJson order independent" {
    const a_obj = [_]Value.KeyValue{
        .{ .key = "a", .value = .{ .Int = 1 } },
        .{ .key = "b", .value = .{ .Int = 2 } },
    };
    const b_obj = [_]Value.KeyValue{
        .{ .key = "b", .value = .{ .Int = 2 } },
        .{ .key = "a", .value = .{ .Int = 1 } },
    };
    const out_a = try canonicalJson(testing.allocator, .{ .Object = &a_obj });
    defer testing.allocator.free(out_a);
    const out_b = try canonicalJson(testing.allocator, .{ .Object = &b_obj });
    defer testing.allocator.free(out_b);
    try testing.expectEqualStrings(out_a, out_b);
    try testing.expectEqualStrings("{\"a\":1,\"b\":2}", out_a);
}

test "canonicalJson rejects duplicate object keys (audit D3)" {
    // Value.Object is a slice of KeyValue, so duplicates are structurally
    // expressible. RFC 8785 §3.2.3 disallows them; we reject with
    // error.DuplicateObjectKey rather than silently emitting both.
    const dup = [_]Value.KeyValue{
        .{ .key = "x", .value = .{ .Int = 1 } },
        .{ .key = "x", .value = .{ .Int = 2 } },
    };
    const result = canonicalJson(testing.allocator, .{ .Object = &dup });
    try testing.expectError(error.DuplicateObjectKey, result);
}

// F-0009: object KEYS take a different path from string values — they are
// transcoded to UTF-16 for sorting before anything is emitted. The key buffer
// used to be allocated undefined and a `defer` freed EVERY slot, so a key that
// failed to transcode made the defer free the never-written slots behind it
// (segfault at 0xaaaa… in Debug, heap corruption in ReleaseFast).
//
// What these prove: a bad key at a position that leaves later slots (and, for
// the OOM sweep, every slot in turn) unwritten is reported as an error, with
// no invalid free and no leak under `testing.allocator`.
// What they do not prove: anything about ReleaseFast builds, nor about
// `signEnvelope`, which reaches this code but is not exercised here. Note a
// lone-surrogate KEY reports `InvalidUtf8` (the transcoder's verdict), whereas
// a lone-surrogate VALUE reports `LoneSurrogate`; both are rejections.
test "canonicalJson rejects invalid UTF-8 in an object key without freeing unwritten slots (F-0009)" {
    const kvs = [_]Value.KeyValue{
        .{ .key = "ok", .value = .Null },
        .{ .key = "\xFF", .value = .Null },
        .{ .key = "later", .value = .Null },
    };
    const out = canonicalJson(testing.allocator, .{ .Object = &kvs });
    try testing.expectError(error.InvalidUtf8, out);
}

test "canonicalJson rejects a lone surrogate in an object key without freeing unwritten slots (F-0009)" {
    const kvs = [_]Value.KeyValue{
        .{ .key = "ok", .value = .Null },
        .{ .key = "\xED\xA0\x80", .value = .Null },
        .{ .key = "later", .value = .Null },
    };
    const out = canonicalJson(testing.allocator, .{ .Object = &kvs });
    try testing.expectError(error.InvalidUtf8, out);
}

fn f0009CanonicalObject(allocator: std.mem.Allocator) !void {
    const kvs = [_]Value.KeyValue{
        .{ .key = "b", .value = .{ .Int = 1 } },
        .{ .key = "a", .value = .{ .String = "x" } },
        .{ .key = "c", .value = .Null },
    };
    const out = try canonicalJson(allocator, .{ .Object = &kvs });
    allocator.free(out);
}

test "canonicalJson survives OOM at every allocation while transcoding object keys (F-0009)" {
    try testing.checkAllAllocationFailures(testing.allocator, f0009CanonicalObject, .{});
}

test "canonicalJson rejects lone surrogate in string (audit D6)" {
    // 0xED 0xA0 0x80 is the UTF-8 encoding of U+D800 (high surrogate). RFC
    // 8785 §3.2.2.2 says input MUST be well-formed Unicode; the canonical
    // serializer must refuse such sequences.
    const lone_surrogate = "\xED\xA0\x80";
    const out = canonicalJson(testing.allocator, .{ .String = lone_surrogate });
    try testing.expectError(error.LoneSurrogate, out);
}

test "canonicalJson rejects invalid UTF-8 in string (audit D6)" {
    // 0xC0 is not a legal UTF-8 lead byte. The codepoint-aware escape loop
    // (audit D2) flags it.
    const bad = "\xC0\x80";
    const out = canonicalJson(testing.allocator, .{ .String = bad });
    try testing.expectError(error.InvalidUtf8, out);
}

// F-0247: mirrors conformance/sdk-envelope/canonical-json-utf8-vectors.json
// (a Zig test cannot embed a file outside its package). Every "reject" vector
// is refused as a string value and as an object key; every "accept" vector is
// emitted verbatim in both positions.
const f0247_reject = [_][]const u8{
    "\xC0\xAF",         "\xC1\xBF",         "\xE0\x80\xAF",     "\xE0\x9F\xBF",
    "\xE0\x80\x80",     "\xF0\x80\x80\xAF", "\xF0\x8F\xBF\xBF", "\xF4\x90\x80\x80",
    "\xF4\xBF\xBF\xBF", "\xF5\x80\x80\x80", "\xF7\xBF\xBF\xBF", "\xF8\x88\x80\x80\x80",
    "\xFF",             "\xED\xA0\x80",     "\xED\xBF\xBF",     "\xE2\x82",
    "\xF0\x9F\x98",     "\x80",             "\xEF\x41",         "\xEF\xBF",
    "\x41\xE0\x80\xAF\x42",
};
const f0247_accept = [_][]const u8{
    "\xC2\x80",     "\xDF\xBF",         "\xE0\xA0\x80",     "\xED\x9F\xBF", "\xEE\x80\x80",
    "\xEF\xBF\xBD", "\xEF\xBF\xBF",     "\xF0\x90\x80\x80", "\xF4\x8F\xBF\xBF",
};

test "canonicalJson refuses ill-formed UTF-8 as a value and as a key (F-0247)" {
    for (f0247_reject) |bad| {
        if (canonicalJson(testing.allocator, .{ .String = bad })) |out| {
            testing.allocator.free(out);
            return error.TestUnexpectedResult;
        } else |err| switch (err) {
            error.InvalidUtf8, error.LoneSurrogate => {},
            else => return err,
        }
        const kvs = [_]Value.KeyValue{.{ .key = bad, .value = .{ .Int = 1 } }};
        if (canonicalJson(testing.allocator, .{ .Object = &kvs })) |out| {
            testing.allocator.free(out);
            return error.TestUnexpectedResult;
        } else |err| switch (err) {
            error.InvalidUtf8, error.LoneSurrogate => {},
            else => return err,
        }
    }
}

test "canonicalJson keeps well-formed UTF-8 verbatim as a value and as a key (F-0247)" {
    for (f0247_accept) |good| {
        const out = try canonicalJson(testing.allocator, .{ .String = good });
        defer testing.allocator.free(out);
        const want = try std.mem.concat(testing.allocator, u8, &.{ "\"", good, "\"" });
        defer testing.allocator.free(want);
        try testing.expectEqualSlices(u8, want, out);

        const kvs = [_]Value.KeyValue{.{ .key = good, .value = .{ .Int = 1 } }};
        const out_k = try canonicalJson(testing.allocator, .{ .Object = &kvs });
        defer testing.allocator.free(out_k);
        const want_k = try std.mem.concat(testing.allocator, u8, &.{ "{\"", good, "\":1}" });
        defer testing.allocator.free(want_k);
        try testing.expectEqualSlices(u8, want_k, out_k);
    }
}

test "canonicalJson preserves valid astral codepoint (😀, U+1F600)" {
    // The codepoint-aware escape loop must emit the full 4-byte UTF-8
    // sequence verbatim (audit D2). A bytewise loop with a 0x80-range
    // escape entry would corrupt it.
    const smiley = "\xF0\x9F\x98\x80";
    const out = try canonicalJson(testing.allocator, .{ .String = smiley });
    defer testing.allocator.free(out);
    // Output is a JSON string literal: opening quote + 4 UTF-8 bytes +
    // closing quote.
    try testing.expectEqualStrings("\"\xF0\x9F\x98\x80\"", out);
}

test "canonicalJson sorts astral key before BMP key (UTF-16 order, audit D1)" {
    // U+1F600 ("😀") UTF-16 = 0xD83D 0xDE00. U+E000 () UTF-16 = 0xE000.
    // In UTF-16 code-unit order, 0xD83D < 0xE000, so "😀" sorts first.
    // A naive byte-compare would put "" first (0xEE < 0xF0). This vector
    // would have silently broken cross-tier sigs once a non-ASCII key
    // landed in any envelope.
    const obj = [_]Value.KeyValue{
        .{ .key = "\xEE\x80\x80", .value = .{ .Int = 1 } }, // U+E000
        .{ .key = "\xF0\x9F\x98\x80", .value = .{ .Int = 2 } }, // U+1F600
    };
    const out = try canonicalJson(testing.allocator, .{ .Object = &obj });
    defer testing.allocator.free(out);
    // Astral key sorts first, then BMP private-use key.
    try testing.expectEqualStrings("{\"\xF0\x9F\x98\x80\":2,\"\xEE\x80\x80\":1}", out);
}

test "canonicalJson formats floats per ECMA-262 (audit D5)" {
    // Re-derived (digits, k) re-emission. These match the TS reference
    // String(x) / JSON.stringify(x).
    const cases = [_]struct { in: f64, want: []const u8 }{
        .{ .in = 0.1, .want = "0.1" },
        .{ .in = 1e21, .want = "1e+21" },
        .{ .in = 1e-7, .want = "1e-7" },
        .{ .in = 1e-300, .want = "1e-300" },
    };
    for (cases) |c| {
        const out = try canonicalJson(testing.allocator, .{ .Float = c.in });
        defer testing.allocator.free(out);
        try testing.expectEqualStrings(c.want, out);
    }
}

test "round trip" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{
        .{ .key = "kind", .value = .{ .String = "hello" } },
        .{ .key = "n", .value = .{ .Int = 7 } },
    };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(r.ok);
}

test "rejects missing fields" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    // Zero out sig.
    const broken = SignedEnvelope{
        .payload = env.payload,
        .sig = "",
        .pubkey = env.pubkey,
        .nonce = env.nonce,
        .expiresAt = env.expiresAt,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &broken,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(!r.ok);
    try testing.expectEqual(VerifyEnvelopeReason.missing_fields, r.reason.?);
}

test "rejects expired" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .now_ms = 1_000_000_000_000 + 1_000_000,
    });
    defer r.deinit();
    try testing.expectEqual(VerifyEnvelopeReason.expired, r.reason.?);
}

test "rejects bad json" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    const broken = SignedEnvelope{
        .payload = "not json{",
        .sig = env.sig,
        .pubkey = env.pubkey,
        .nonce = env.nonce,
        .expiresAt = env.expiresAt,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &broken,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expectEqual(VerifyEnvelopeReason.bad_json, r.reason.?);
}

test "rejects envelope mismatch" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    const tampered = SignedEnvelope{
        .payload = env.payload,
        .sig = env.sig,
        .pubkey = env.pubkey,
        .nonce = env.nonce + 1,
        .expiresAt = env.expiresAt,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &tampered,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expectEqual(VerifyEnvelopeReason.envelope_mismatch, r.reason.?);
}

test "rejects bad sig" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    // Flip a hex char in the middle.
    var sig_buf = try testing.allocator.dupe(u8, env.sig);
    defer testing.allocator.free(sig_buf);
    const mid = sig_buf.len / 2;
    sig_buf[mid] = if (sig_buf[mid] == '1') '2' else '1';
    const broken = SignedEnvelope{
        .payload = env.payload,
        .sig = sig_buf,
        .pubkey = env.pubkey,
        .nonce = env.nonce,
        .expiresAt = env.expiresAt,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &broken,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expectEqual(VerifyEnvelopeReason.bad_sig, r.reason.?);
}

test "rejects pubkey not allowed" {
    var alice = signerForFn(alicePriv());
    var bob = signerForFn(bobPriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &alice.ctx,
        .pubkey_hex = &alice.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    const bob_hex: []const u8 = &bob.pubkey_hex;
    const keys = [_][]const u8{bob_hex};
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .expected_keys = &keys,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expectEqual(VerifyEnvelopeReason.pubkey_not_allowed, r.reason.?);
}

test "accepts pubkey in allowlist" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    const keys = [_][]const u8{env.pubkey};
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .expected_keys = &keys,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(r.ok);
}

// ---------------------------------------------------------------------------
// BUG-008 size guards: oversized payload / sig / pubkey return TOO_LARGE
// BEFORE any JSON parse or ECDSA verify work runs.
// ---------------------------------------------------------------------------

test "size guard rejects oversized payload" {
    const big_payload = try testing.allocator.alloc(u8, MAX_ENVELOPE_PAYLOAD_BYTES + 1);
    defer testing.allocator.free(big_payload);
    @memset(big_payload, 'x');
    const env = SignedEnvelope{
        .payload = big_payload,
        .sig = "deadbeef",
        .pubkey = "02deadbeef",
        .nonce = 1,
        .expiresAt = 2,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(!r.ok);
    try testing.expectEqual(VerifyEnvelopeReason.too_large, r.reason.?);
}

test "size guard rejects oversized sig" {
    const big_sig = try testing.allocator.alloc(u8, MAX_ENVELOPE_FIELD_BYTES + 1);
    defer testing.allocator.free(big_sig);
    @memset(big_sig, 'a');
    const env = SignedEnvelope{
        .payload = "{}",
        .sig = big_sig,
        .pubkey = "02deadbeef",
        .nonce = 1,
        .expiresAt = 2,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(!r.ok);
    try testing.expectEqual(VerifyEnvelopeReason.too_large, r.reason.?);
}

test "size guard rejects oversized pubkey" {
    const big_pk = try testing.allocator.alloc(u8, MAX_ENVELOPE_FIELD_BYTES + 1);
    defer testing.allocator.free(big_pk);
    @memset(big_pk, 'b');
    const env = SignedEnvelope{
        .payload = "{}",
        .sig = "deadbeef",
        .pubkey = big_pk,
        .nonce = 1,
        .expiresAt = 2,
    };
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(!r.ok);
    try testing.expectEqual(VerifyEnvelopeReason.too_large, r.reason.?);
}

test "size guard accepts normal-sized envelope" {
    var signer = signerForFn(alicePriv());
    const data = [_]Value.KeyValue{ .{ .key = "ok", .value = .{ .Int = 1 } } };
    var env = try signEnvelope(testing.allocator, .{
        .data = &data,
        .sign_fn = TestSigner.signCallback,
        .sign_ctx = &signer.ctx,
        .pubkey_hex = &signer.pubkey_hex,
        .now_ms = 1_000_000_000_000,
    });
    defer env.deinit(testing.allocator);
    var r = try verifyEnvelope(testing.allocator, .{
        .envelope = &env,
        .now_ms = 1_000_000_000_500,
    });
    defer r.deinit();
    try testing.expect(r.ok);
}
