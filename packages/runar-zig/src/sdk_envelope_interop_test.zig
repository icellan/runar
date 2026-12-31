//! Cross-tier interop test for the signed-envelope wire protocol.
//!
//! Loads `conformance/sdk-envelope/fixtures.json` (TS reference) and asserts
//! canonical_json byte-parity + verify ok/reason parity. See CLAUDE.md
//! §"Seven SDKs Must Stay in Sync".

const std = @import("std");
const envelope = @import("sdk_envelope.zig");
const envelope_sign = @import("sdk_envelope_sign.zig");

const FIXTURE_REL_PATH = "../../conformance/sdk-envelope/fixtures.json";

fn loadFixtureBytes(allocator: std.mem.Allocator) ![]u8 {
    return std.Io.Dir.cwd().readFileAlloc(std.testing.io, FIXTURE_REL_PATH, allocator, .limited(1024 * 1024));
}

/// Convert a std.json.Value into our envelope.Value tree. Caller owns the
/// returned tree; freed via `freeValue`.
fn jsonToValue(allocator: std.mem.Allocator, j: std.json.Value) !envelope.Value {
    switch (j) {
        .null => return .Null,
        .bool => |b| return .{ .Bool = b },
        .integer => |i| return .{ .Int = i },
        .float => |f| return .{ .Float = f },
        .number_string => |s| {
            // Try parse as int first, fall back to float.
            const parsed = std.fmt.parseInt(i64, s, 10) catch null;
            if (parsed) |i| return .{ .Int = i };
            const f = try std.fmt.parseFloat(f64, s);
            return .{ .Float = f };
        },
        .string => |s| return .{ .String = try allocator.dupe(u8, s) },
        .array => |arr| {
            const out = try allocator.alloc(envelope.Value, arr.items.len);
            for (arr.items, 0..) |e, i| out[i] = try jsonToValue(allocator, e);
            return .{ .Array = out };
        },
        .object => |obj| {
            const out = try allocator.alloc(envelope.Value.KeyValue, obj.count());
            var it = obj.iterator();
            var i: usize = 0;
            while (it.next()) |entry| : (i += 1) {
                out[i] = .{
                    .key = try allocator.dupe(u8, entry.key_ptr.*),
                    .value = try jsonToValue(allocator, entry.value_ptr.*),
                };
            }
            return .{ .Object = out };
        },
    }
}

fn freeValue(allocator: std.mem.Allocator, v: envelope.Value) void {
    switch (v) {
        .String => |s| allocator.free(s),
        .Array => |arr| {
            for (arr) |e| freeValue(allocator, e);
            allocator.free(arr);
        },
        .Object => |kvs| {
            for (kvs) |kv| {
                allocator.free(kv.key);
                freeValue(allocator, kv.value);
            }
            allocator.free(kvs);
        },
        else => {},
    }
}

test "interop: canonical_json byte parity across every vector" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const vectors = parsed.value.object.get("canonical_json_vectors").?.array;
    for (vectors.items, 0..) |entry, i| {
        const input_json = entry.object.get("input").?;
        const expected = entry.object.get("expected").?.string;
        const input_value = try jsonToValue(allocator, input_json);
        defer freeValue(allocator, input_value);
        const got = try envelope.canonicalJson(allocator, input_value);
        defer allocator.free(got);
        std.testing.expectEqualStrings(expected, got) catch |err| {
            std.debug.print("vector {d}: got {s} want {s}\n", .{ i, got, expected });
            return err;
        };
    }
}

fn envelopeFromJson(allocator: std.mem.Allocator, obj: std.json.ObjectMap) !envelope.SignedEnvelope {
    return .{
        .payload = try allocator.dupe(u8, obj.get("payload").?.string),
        .sig = try allocator.dupe(u8, obj.get("sig").?.string),
        .pubkey = try allocator.dupe(u8, obj.get("pubkey").?.string),
        .nonce = obj.get("nonce").?.integer,
        .expiresAt = obj.get("expiresAt").?.integer,
    };
}

test "interop: verify valid envelope" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const valid = parsed.value.object.get("valid_envelope").?.object;
    const env = try envelopeFromJson(allocator, valid);
    defer env.deinit(allocator);
    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
    defer r.deinit();
    try std.testing.expect(r.ok);
}

test "interop: every rejection vector returns the listed reason" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const rejections = parsed.value.object.get("rejection_vectors").?.array;
    for (rejections.items) |rv| {
        const reason_wire = rv.object.get("reason").?.string;
        const env = try envelopeFromJson(allocator, rv.object.get("envelope").?.object);
        defer env.deinit(allocator);
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        const vid = if (rv.object.get("_vector_id")) |v| v.string else reason_wire;
        if (r.ok) {
            std.debug.print("rejection {s} ({s}): expected ok=false\n", .{ reason_wire, vid });
            return error.TestUnexpectedResult;
        }
        if (!std.mem.eql(u8, reason_wire, r.reason.?.wire())) {
            std.debug.print("rejection {s} ({s}): got {s}\n", .{ reason_wire, vid, r.reason.?.wire() });
            return error.TestUnexpectedResult;
        }
    }
}

// GK-BUG-008. A supplied allowlist is used as given, so an EMPTY list allows
// nobody; a JSON null (not supplied) leaves `expected_keys` at its null
// default and skips the check. al2 is the control that reddens if a fix
// treats an absent allowlist like an empty one.
test "interop: allowlist vectors (empty denies, null skips)" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const env = try envelopeFromJson(allocator, parsed.value.object.get("valid_envelope").?.object);
    defer env.deinit(allocator);

    const avs = parsed.value.object.get("allowlist_vectors").?.array;
    try std.testing.expect(avs.items.len > 0);
    for (avs.items) |av| {
        const obj = av.object;
        const vid = obj.get("_vector_id").?.string;
        var opts = envelope.VerifyEnvelopeOpts{ .envelope = &env, .now_ms = now_ms };
        var keys: std.ArrayList([]const u8) = .empty;
        defer keys.deinit(allocator);
        switch (obj.get("expected_keys").?) {
            .array => |a| {
                for (a.items) |k| try keys.append(allocator, k.string);
                opts.expected_keys = keys.items;
            },
            else => {},
        }
        var r = try envelope.verifyEnvelope(allocator, opts);
        defer r.deinit();
        if (obj.get("expect_ok").?.bool) {
            if (!r.ok) {
                std.debug.print("{s}: expected ok=true, got reason={s}\n", .{ vid, if (r.reason) |x| x.wire() else "-" });
                return error.TestUnexpectedResult;
            }
            continue;
        }
        if (r.ok) {
            std.debug.print("{s}: expected ok=false\n", .{vid});
            return error.TestUnexpectedResult;
        }
        try std.testing.expectEqualStrings(obj.get("reason").?.string, r.reason.?.wire());
    }
}

// GAP-064 cross-tier signing reproduction. Signing the SAME payload with the
// SAME key (priv=1) via RFC 6979 deterministic ECDSA whose nonce uses PLAIN
// SHA-256 (sdk_envelope_sign.signDigestLowSDer) MUST yield the byte-identical
// low-S DER signature the TS reference committed. This is the Zig fix: the
// envelope signing path no longer routes through bsvz's SHA-256d-nonce
// signDigest256 (which diverges), but through the module's own RFC 6979 nonce;
// Zig stdlib's EcdsaSecp256k1Sha256 diverges too (it mixes in a noise block).
test "interop: signing vectors reproduce the reference DER byte-for-byte" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    // Alice private key = 1 (32-byte big-endian).
    var priv: [32]u8 = [_]u8{0} ** 32;
    priv[31] = 1;

    const svs = parsed.value.object.get("signing_vectors").?.array;
    try std.testing.expect(svs.items.len > 0);
    for (svs.items) |sv| {
        const data_obj = sv.object.get("data").?.object;
        const nonce = sv.object.get("nonce").?.integer;
        const expires_at = sv.object.get("expiresAt").?.integer;
        const expected_payload = sv.object.get("expected_payload").?.string;
        const expected_sig = sv.object.get("expected_sig").?.string;

        // Build merged object: { ...data, nonce, expiresAt } as our Value tree.
        const merged = try allocator.alloc(envelope.Value.KeyValue, data_obj.count() + 2);
        defer {
            for (merged) |kv| {
                allocator.free(kv.key);
                freeValue(allocator, kv.value);
            }
            allocator.free(merged);
        }
        var it = data_obj.iterator();
        var i: usize = 0;
        while (it.next()) |entry| : (i += 1) {
            merged[i] = .{
                .key = try allocator.dupe(u8, entry.key_ptr.*),
                .value = try jsonToValue(allocator, entry.value_ptr.*),
            };
        }
        merged[i] = .{ .key = try allocator.dupe(u8, "nonce"), .value = .{ .Int = nonce } };
        merged[i + 1] = .{ .key = try allocator.dupe(u8, "expiresAt"), .value = .{ .Int = expires_at } };

        const payload = try envelope.canonicalJson(allocator, .{ .Object = merged });
        defer allocator.free(payload);
        try std.testing.expectEqualStrings(expected_payload, payload);

        // Sign sha256(payload) with priv=1 deterministic ECDSA (plain SHA-256
        // nonce) -> low-S DER, hex-encode, compare byte-for-byte.
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(payload, &digest, .{});
        var der_buf: [72]u8 = undefined;
        const der = try envelope_sign.signDigestLowSDer(priv, digest, &der_buf);

        const der_hex = try envelope.bytesToHex(allocator, der);
        defer allocator.free(der_hex);
        try std.testing.expectEqualStrings(expected_sig, der_hex);
    }
}

// The SDK convenience path `signEnvelopeWithKey` must produce the same
// cross-tier sv1 signature AND self-verify — proving overlay apps get
// byte-identical, verifiable envelopes without hand-rolling a sign_fn.
test "interop: signEnvelopeWithKey reproduces sv1 + self-verifies" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    // Locate sv1 in the fixture.
    const svs = parsed.value.object.get("signing_vectors").?.array;
    var sv1: ?std.json.ObjectMap = null;
    for (svs.items) |sv| {
        if (std.mem.eql(u8, sv.object.get("_vector_id").?.string, "sv1-ascii")) sv1 = sv.object;
    }
    const v = sv1.?;
    const nonce = v.get("nonce").?.integer;
    const expires_at = v.get("expiresAt").?.integer;
    const expected_sig = v.get("expected_sig").?.string;

    var priv: [32]u8 = [_]u8{0} ** 32;
    priv[31] = 1;

    // sv1 data = { kind: "order", qty: 3 }.
    const data = [_]envelope.Value.KeyValue{
        .{ .key = "kind", .value = .{ .String = "order" } },
        .{ .key = "qty", .value = .{ .Int = 3 } },
    };
    const env = try envelope.signEnvelopeWithKey(allocator, .{
        .data = &data,
        .private_key = priv,
        .ttl_ms = expires_at - nonce,
        .now_ms = nonce,
    });
    defer env.deinit(allocator);

    try std.testing.expectEqualStrings(expected_sig, env.sig);

    var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = nonce + 500 });
    defer r.deinit();
    try std.testing.expect(r.ok);
}

// RFC 8785 §3.2.2.2 — canonical_json MUST reject malformed Unicode (lone
// surrogate). See audits/canonical-json-rfc8785-parity.md §3 rec 6 (D6).
//
// Each input is reconstructed from a UTF-16 code-unit array so that JSON-parse
// divergence (Go's encoding/json folds to U+FFFD, Ruby errors at parse-time,
// etc.) does not mask the canonical_json behaviour we are gating.
test "interop: canonical_json rejects malformed Unicode (D6)" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const rvs = parsed.value.object.get("canonical_json_rejection_vectors").?.array;
    try std.testing.expect(rvs.items.len > 0);
    for (rvs.items) |rv| {
        const key = rv.object.get("input_object_key").?.string;
        const units = rv.object.get("input_value_utf16_units").?.array;
        // Encode each code unit as its (illegal-for-surrogates) 3-byte UTF-8
        // form so the canonical_json byte loop sees the lone surrogate
        // pattern verbatim.
        var bad_bytes: std.ArrayListUnmanaged(u8) = .empty;
        defer bad_bytes.deinit(allocator);
        for (units.items) |u| {
            const cp: u32 = @intCast(u.integer);
            try bad_bytes.append(allocator, @intCast(0xe0 | (cp >> 12)));
            try bad_bytes.append(allocator, @intCast(0x80 | ((cp >> 6) & 0x3f)));
            try bad_bytes.append(allocator, @intCast(0x80 | (cp & 0x3f)));
        }
        const kvs = try allocator.alloc(envelope.Value.KeyValue, 1);
        kvs[0] = .{
            .key = try allocator.dupe(u8, key),
            .value = .{ .String = try allocator.dupe(u8, bad_bytes.items) },
        };
        const input_value: envelope.Value = .{ .Object = kvs };
        defer freeValue(allocator, input_value);
        if (envelope.canonicalJson(allocator, input_value)) |got| {
            defer allocator.free(got);
            std.debug.print("vector did NOT reject lone surrogate; got {s}\n", .{got});
            return error.TestExpectedError;
        } else |err| {
            // R-262: assert WHICH error. `else |_| {}` accepted any error at
            // all — proven vacuous by neutering canonicalJson to return
            // error.OutOfMemory unconditionally, after which this test stayed
            // green.
            try std.testing.expectEqual(envelope.CanonicalError.LoneSurrogate, err);
        }

        // CONTROL: the same object, the same key, the same code path — the
        // only change is that U+D800 is now the HIGH half of a valid pair
        // (U+1F600). It must serialise, and byte-identically to every other
        // tier. Without this the test passes for a guard that rejects
        // everything.
        {
            const good_kvs = try allocator.alloc(envelope.Value.KeyValue, 1);
            const good_value: envelope.Value = .{ .Object = good_kvs };
            good_kvs[0] = .{
                .key = try allocator.dupe(u8, key),
                .value = .{ .String = try allocator.dupe(u8, "\u{1F600}") },
            };
            defer freeValue(allocator, good_value);
            const good = try envelope.canonicalJson(allocator, good_value);
            defer allocator.free(good);
            const want = try std.fmt.allocPrint(allocator, "{{\"{s}\":\"😀\"}}", .{key});
            defer allocator.free(want);
            try std.testing.expectEqualStrings(want, good);
        }
    }
}

// R-260. verifyEnvelope must bound payload nesting ITSELF rather than inherit
// whatever cap std.json happens to impose, because that cap differs per tier
// (ruby 100, rust 127, ts/go/python/zig none — THIS tier's scanner is
// iterative and took 100001 without complaint, java a StackOverflowError whose
// threshold is the JVM's -Xss flag). All seven tiers enforce
// MAX_ENVELOPE_PAYLOAD_DEPTH on the payload TEXT, so the same bytes get the
// same VerifyEnvelopeReason everywhere.
test "interop: shared payload depth bound" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    const limit = parsed.value.object.get("payload_depth_limit").?.integer;
    try std.testing.expectEqual(@as(i64, @intCast(envelope.MAX_ENVELOPE_PAYLOAD_DEPTH)), limit);

    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const dvs = parsed.value.object.get("depth_vectors").?.array;
    try std.testing.expect(dvs.items.len > 0);
    for (dvs.items) |dv| {
        const obj = dv.object;
        const vid = obj.get("_vector_id").?.string;
        const e = obj.get("envelope").?.object;
        const env = envelope.SignedEnvelope{
            .payload = e.get("payload").?.string,
            .sig = e.get("sig").?.string,
            .pubkey = e.get("pubkey").?.string,
            .nonce = e.get("nonce").?.integer,
            .expiresAt = e.get("expiresAt").?.integer,
        };
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        if (obj.get("expect_ok").?.bool) {
            if (!r.ok) {
                std.debug.print("{s}: expected ok=true, got reason={s}\n", .{ vid, if (r.reason) |x| x.wire() else "-" });
                return error.TestUnexpectedResult;
            }
            continue;
        }
        if (r.ok) {
            std.debug.print("{s}: expected ok=false\n", .{vid});
            return error.TestUnexpectedResult;
        }
        try std.testing.expectEqualStrings(obj.get("reason").?.string, r.reason.?.wire());
    }
}

// R2-DUPKEY. A payload object with two members of the same key (compared
// after unescaping, at any depth) is bad-json, decided in the parse step:
// after expired, before envelope-mismatch / bad-sig. std.json's Value parser
// already refuses a duplicate field by default (ParseOptions
// .duplicate_field_behavior = .@"error"), so this tier pins that behaviour
// rather than changing it; the dkc* controls (same key in DIFFERENT objects)
// must stay ok.
test "interop: duplicate-key vectors" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const vs = parsed.value.object.get("duplicate_key_vectors").?.array;
    try std.testing.expect(vs.items.len > 0);
    var failures: usize = 0;
    for (vs.items) |v| {
        const obj = v.object;
        const vid = obj.get("_vector_id").?.string;
        const e = obj.get("envelope").?.object;
        const env = envelope.SignedEnvelope{
            .payload = e.get("payload").?.string,
            .sig = e.get("sig").?.string,
            .pubkey = e.get("pubkey").?.string,
            .nonce = e.get("nonce").?.integer,
            .expiresAt = e.get("expiresAt").?.integer,
        };
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        const want: []const u8 = if (obj.get("expect_ok").?.bool) "ok" else obj.get("reason").?.string;
        const got: []const u8 = if (r.ok) "ok" else r.reason.?.wire();
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("{s}: got {s}, want {s}\n", .{ vid, got, want });
            failures += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}

// F-296. The DoS size bound is hard-coded per tier; the fixture's
// `size_limits` is the shared source of truth and every tier pins its own
// constants to it. Then `size_vectors` is replayed: one byte over each limit
// must be 'too-large'; exactly at the limit must be rejected for a LATER
// reason (so the guard is not off by one). Proves this tier returns the
// fixture reason; does not prove the other six tiers agree -- each replays
// this same fixture -- and says nothing about the sig/pubkey being well-formed.
test "interop: size limits and size vectors" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    const limits = parsed.value.object.get("size_limits").?.object;
    try std.testing.expectEqual(@as(i64, @intCast(envelope.MAX_ENVELOPE_PAYLOAD_BYTES)), limits.get("max_payload_bytes").?.integer);
    try std.testing.expectEqual(@as(i64, @intCast(envelope.MAX_ENVELOPE_FIELD_BYTES)), limits.get("max_field_bytes").?.integer);

    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const ve = parsed.value.object.get("valid_envelope").?.object;
    const svs = parsed.value.object.get("size_vectors").?.array;
    try std.testing.expect(svs.items.len >= 6);
    for (svs.items) |sv| {
        const obj = sv.object;
        const vid = obj.get("_vector_id").?.string;
        const field = obj.get("field").?.string;
        const big = try allocator.alloc(u8, @intCast(obj.get("length").?.integer));
        defer allocator.free(big);
        @memset(big, 'x');
        var env = envelope.SignedEnvelope{
            .payload = ve.get("payload").?.string,
            .sig = ve.get("sig").?.string,
            .pubkey = ve.get("pubkey").?.string,
            .nonce = ve.get("nonce").?.integer,
            .expiresAt = ve.get("expiresAt").?.integer,
        };
        if (std.mem.eql(u8, field, "payload")) {
            env.payload = big;
        } else if (std.mem.eql(u8, field, "sig")) {
            env.sig = big;
        } else if (std.mem.eql(u8, field, "pubkey")) {
            env.pubkey = big;
        } else {
            std.debug.print("{s}: unknown field {s}\n", .{ vid, field });
            return error.TestUnexpectedResult;
        }
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        if (r.ok) {
            std.debug.print("{s}: expected ok=false\n", .{vid});
            return error.TestUnexpectedResult;
        }
        const too_large = r.reason.? == .too_large;
        if (too_large != obj.get("expect_too_large").?.bool) {
            std.debug.print("{s}: reason={s}\n", .{ vid, r.reason.?.wire() });
            return error.TestUnexpectedResult;
        }
    }
}

// F-138. A high-S signature (s replaced by N - s) is still a valid ECDSA
// signature, and the TS reference accepts it: BIP-62's low-S rule is
// transaction-script policy, not part of the envelope protocol. Ruby used to
// reject it as bad-sig. Proves this tier reaches the TS verdict on the
// fixture's high-S envelope; it does not prove anything about signing (every
// tier's signer still emits low-S).
test "interop: malleability vectors reach the TS verdict" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const mvs = parsed.value.object.get("malleability_vectors").?.array;
    try std.testing.expect(mvs.items.len > 0);
    for (mvs.items) |mv| {
        const obj = mv.object;
        const vid = obj.get("_vector_id").?.string;
        const e = obj.get("envelope").?.object;
        const env = envelope.SignedEnvelope{
            .payload = e.get("payload").?.string,
            .sig = e.get("sig").?.string,
            .pubkey = e.get("pubkey").?.string,
            .nonce = e.get("nonce").?.integer,
            .expiresAt = e.get("expiresAt").?.integer,
        };
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        if (obj.get("expect_ok").?.bool) {
            if (!r.ok) {
                std.debug.print("{s}: expected ok=true, got reason={s}\n", .{ vid, if (r.reason) |x| x.wire() else "-" });
                return error.TestUnexpectedResult;
            }
            continue;
        }
        if (r.ok) {
            std.debug.print("{s}: expected ok=false\n", .{vid});
            return error.TestUnexpectedResult;
        }
        try std.testing.expectEqualStrings(obj.get("reason").?.string, r.reason.?.wire());
    }
}

// R-261. An EXPLICIT clock skew of 0 must mean 0, not "not supplied". Six
// tiers already distinguished the two (this one via a struct default); Go
// conflated them and silently gave a caller asking for strict expiry a
// five-second replay window, and both Go and Java did the same with the
// now-override. A null in the vector means the caller supplies nothing and the
// tier default applies -- cs2 and cs3 are the controls that redden if a fix
// made explicit zero strict by dropping the default.
test "interop: explicit clock skew and now overrides" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    const ve = parsed.value.object.get("valid_envelope").?.object;
    const env = envelope.SignedEnvelope{
        .payload = ve.get("payload").?.string,
        .sig = ve.get("sig").?.string,
        .pubkey = ve.get("pubkey").?.string,
        .nonce = ve.get("nonce").?.integer,
        .expiresAt = ve.get("expiresAt").?.integer,
    };

    const cvs = parsed.value.object.get("clock_skew_vectors").?.array;
    try std.testing.expect(cvs.items.len > 0);
    for (cvs.items) |cv| {
        const obj = cv.object;
        const vid = obj.get("_vector_id").?.string;
        var opts = envelope.VerifyEnvelopeOpts{
            .envelope = &env,
            .now_ms = obj.get("now_ms").?.integer,
        };
        // A JSON null means the caller supplies nothing, so the struct default
        // (5_000) stands; a number is used as given, zero included.
        switch (obj.get("clock_skew_ms").?) {
            .integer => |i| opts.clock_skew_ms = i,
            else => {},
        }
        var r = try envelope.verifyEnvelope(allocator, opts);
        defer r.deinit();
        if (obj.get("expect_ok").?.bool) {
            if (!r.ok) {
                std.debug.print("{s}: expected ok=true, got reason={s}\n", .{ vid, if (r.reason) |x| x.wire() else "-" });
                return error.TestUnexpectedResult;
            }
            continue;
        }
        if (r.ok) {
            std.debug.print("{s}: expected ok=false\n", .{vid});
            return error.TestUnexpectedResult;
        }
        try std.testing.expectEqualStrings(obj.get("reason").?.string, r.reason.?.wire());
    }
}

// GK-BUG-009 (it4). readI64 ran @intFromFloat on a JSON float, which is
// safety-checked illegal behaviour (a PANIC in Debug/ReleaseSafe, UB in
// ReleaseFast) for a value outside i64 such as 1e20 — reachable BEFORE the
// ECDSA check, from any unsigned payload. Replayed on its own so the panic is
// not masked by an earlier vector failing first in the loop above.
test "interop: it4 nonce 1e20 is envelope-mismatch, not a panic" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    var found = false;
    for (parsed.value.object.get("rejection_vectors").?.array.items) |rv| {
        const vid = if (rv.object.get("_vector_id")) |v| v.string else continue;
        if (!std.mem.eql(u8, vid, "it4-nonce-exponent-out-of-i64-1e20")) continue;
        found = true;
        const env = try envelopeFromJson(allocator, rv.object.get("envelope").?.object);
        defer env.deinit(allocator);
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        try std.testing.expect(!r.ok);
        try std.testing.expectEqualStrings("envelope-mismatch", r.reason.?.wire());
    }
    try std.testing.expect(found);
}

// R3-GO-UTF8. A payload that is not well-formed UTF-8 is bad-json. The bytes
// cannot ride in a JSON string, so the fixture carries them as payload_hex and
// this tier replays them raw. std.json refuses invalid UTF-8, so Zig already
// answered bad-json; this pins it against a future scanner default. juc1
// (well-formed multi-byte UTF-8) is the control.
test "interop: invalid UTF-8 payload vectors" {
    const allocator = std.testing.allocator;
    const bytes = try loadFixtureBytes(allocator);
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();

    const now_ms = parsed.value.object.get("verify_now_ms").?.integer;
    const vs = parsed.value.object.get("invalid_utf8_vectors").?.array;
    try std.testing.expect(vs.items.len > 0);
    var failures: usize = 0;
    for (vs.items) |v| {
        const obj = v.object;
        const vid = obj.get("_vector_id").?.string;
        const payload = try envelope.hexToBytes(allocator, obj.get("payload_hex").?.string);
        defer allocator.free(payload);
        const env = envelope.SignedEnvelope{
            .payload = payload,
            .sig = obj.get("sig").?.string,
            .pubkey = obj.get("pubkey").?.string,
            .nonce = obj.get("nonce").?.integer,
            .expiresAt = obj.get("expiresAt").?.integer,
        };
        var r = try envelope.verifyEnvelope(allocator, .{ .envelope = &env, .now_ms = now_ms });
        defer r.deinit();
        const want: []const u8 = if (obj.get("expect_ok").?.bool) "ok" else obj.get("reason").?.string;
        const got: []const u8 = if (r.ok) "ok" else r.reason.?.wire();
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("{s}: got {s}, want {s}\n", .{ vid, got, want });
            failures += 1;
        }
    }
    try std.testing.expectEqual(@as(usize, 0), failures);
}

// F-0056: an integer outside -(2^53-1)..2^53-1 is refused on the envelope wire,
// by canonicalJson when it writes and by verifyEnvelope when it reads.
//
// Test proves: this SDK gives the answer in the shared vectors. Every envelope
// in the file is validly signed, so a missing check shows as ok.
// Test does not prove: the other six SDKs (each replays the same file).
test "F-0056 integer domain vectors" {
    const allocator = std.testing.allocator;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/sdk-envelope/integer-domain-vectors.json",
        allocator,
        .limited(1024 * 1024),
    );
    defer allocator.free(bytes);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, bytes, .{});
    defer parsed.deinit();
    const root = parsed.value.object;

    const canonical = root.get("canonical_json").?.array.items;
    try std.testing.expect(canonical.len > 0);
    for (canonical) |item| {
        const v = item.object;
        errdefer std.debug.print("vector {s}\n", .{v.get("_vector_id").?.string});
        var input = try std.json.parseFromSlice(std.json.Value, allocator, v.get("input_text").?.string, .{});
        defer input.deinit();
        const value = try jsonToValue(allocator, input.value);
        defer freeValue(allocator, value);
        if (v.get("expect_refused") != null) {
            try std.testing.expectError(error.UnsafeInteger, envelope.canonicalJson(allocator, value));
        } else {
            const out = try envelope.canonicalJson(allocator, value);
            defer allocator.free(out);
            try std.testing.expectEqualStrings(v.get("expected").?.string, out);
        }
    }

    const verify = root.get("verify").?.array.items;
    try std.testing.expect(verify.len > 0);
    for (verify) |item| {
        const v = item.object;
        errdefer std.debug.print("vector {s}\n", .{v.get("_vector_id").?.string});
        const e = v.get("envelope").?.object;
        const env = envelope.SignedEnvelope{
            .payload = e.get("payload").?.string,
            .sig = e.get("sig").?.string,
            .pubkey = e.get("pubkey").?.string,
            .nonce = e.get("nonce").?.integer,
            .expiresAt = e.get("expiresAt").?.integer,
        };
        var r = try envelope.verifyEnvelope(allocator, .{
            .envelope = &env,
            .now_ms = root.get("verify_now_ms").?.integer,
        });
        defer r.deinit();
        try std.testing.expectEqual(v.get("expect_ok").?.bool, r.ok);
        if (v.get("reason")) |want| try std.testing.expectEqualStrings(want.string, r.reason.?.wire());
    }
}
