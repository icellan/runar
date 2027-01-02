const std = @import("std");
const sdk_types = @import("sdk_types.zig");
const sdk_contract = @import("sdk_contract.zig");
const sdk_state = @import("sdk_state.zig");

pub const LeanCertificate = sdk_types.LeanCertificate;
pub const RunarArtifact = sdk_types.RunarArtifact;
pub const RunarContract = sdk_contract.RunarContract;

pub const DeployedCoverageLevel = enum {
    deployed_exact,
    direct_stateful_prefix,
    direct_stateless,
    template,

    pub fn asStr(self: DeployedCoverageLevel) []const u8 {
        return switch (self) {
            .deployed_exact => "deployed-exact",
            .direct_stateful_prefix => "direct-stateful-prefix",
            .direct_stateless => "direct-stateless",
            .template => "template",
        };
    }
};

pub const VerifyLeanCertificateOptions = struct {
    require_script_sha256: bool = true,
    expected_fold: ?[]const u8 = null,
    expected_theorem_prefix: ?[]const u8 = "RunarVerification.",
    require_direct: bool = false,
    require_exact_locking_script: bool = false,
    allow_stateful_op_return_suffix: bool = false,
};

pub const LeanCertificateVerificationResult = struct {
    allocator: std.mem.Allocator,
    valid: bool,
    reasons: std.ArrayListUnmanaged([]u8) = .empty,
    computed_script_sha256: ?[64]u8 = null,
    scope: ?[]const u8 = null,

    pub fn deinit(self: *LeanCertificateVerificationResult) void {
        for (self.reasons.items) |r| self.allocator.free(r);
        self.reasons.deinit(self.allocator);
    }
};

pub const DeployedLockingScriptVerificationResult = struct {
    allocator: std.mem.Allocator,
    valid: bool,
    reasons: std.ArrayListUnmanaged([]u8) = .empty,
    computed_script_sha256: ?[64]u8 = null,
    scope: ?[]const u8 = null,
    template_matched: bool = false,
    exact_locking_script_covered: bool = false,
    coverage_level: ?DeployedCoverageLevel = null,
    final_locking_script: ?[]u8 = null,
    final_locking_script_sha256: ?[64]u8 = null,

    pub fn deinit(self: *DeployedLockingScriptVerificationResult) void {
        for (self.reasons.items) |r| self.allocator.free(r);
        self.reasons.deinit(self.allocator);
        if (self.final_locking_script) |s| self.allocator.free(s);
    }
};

fn isLowerHex64(s: []const u8) bool {
    if (s.len != 64) return false;
    for (s) |c| {
        if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    }
    return true;
}

fn isEvenHex(s: []const u8) bool {
    if (s.len % 2 != 0) return false;
    for (s) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

pub fn computeArtifactScriptSha256(allocator: std.mem.Allocator, script_hex: []const u8) ![64]u8 {
    if (!isEvenHex(script_hex)) return error.InvalidScriptHex;
    const raw = try allocator.alloc(u8, script_hex.len / 2);
    defer allocator.free(raw);
    _ = try std.fmt.hexToBytes(raw, script_hex);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(raw, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn verifyLeanCertificate(
    allocator: std.mem.Allocator,
    artifact: *const RunarArtifact,
    options: VerifyLeanCertificateOptions,
) !LeanCertificateVerificationResult {
    var res = LeanCertificateVerificationResult{
        .allocator = allocator,
        .valid = false,
    };
    errdefer res.deinit();

    const cert = artifact.lean_certificate orelse {
        try res.reasons.append(allocator, try allocator.dupe(u8, "artifact.leanCertificate is missing"));
        return res;
    };

    const trimmed_theorem = std.mem.trim(u8, cert.theorem, " \t\r\n");
    if (trimmed_theorem.len == 0) {
        try res.reasons.append(allocator, try allocator.dupe(u8, "leanCertificate.theorem must be a non-empty string"));
    } else if (options.expected_theorem_prefix) |prefix| {
        if (prefix.len > 0 and !std.mem.startsWith(u8, cert.theorem, prefix)) {
            try res.reasons.append(allocator, try std.fmt.allocPrint(
                allocator,
                "leanCertificate.theorem must start with \"{s}\", got \"{s}\"",
                .{ prefix, cert.theorem },
            ));
        }
    }

    const valid_dep = std.mem.eql(u8, cert.deployment, "direct") or
        std.mem.eql(u8, cert.deployment, "parametric-ctor") or
        std.mem.eql(u8, cert.deployment, "canonical-ctor");
    if (!valid_dep) {
        try res.reasons.append(allocator, try std.fmt.allocPrint(
            allocator,
            "leanCertificate.deployment must be \"direct\", \"parametric-ctor\", or \"canonical-ctor\", got \"{s}\"",
            .{cert.deployment},
        ));
    } else if (options.require_direct and !std.mem.eql(u8, cert.deployment, "direct")) {
        try res.reasons.append(allocator, try std.fmt.allocPrint(
            allocator,
            "leanCertificate.deployment must be \"direct\" when requireDirect=true, got \"{s}\"",
            .{cert.deployment},
        ));
    }

    const valid_fold = std.mem.eql(u8, cert.fold, "fold-off") or std.mem.eql(u8, cert.fold, "fold-on");
    if (!valid_fold) {
        try res.reasons.append(allocator, try std.fmt.allocPrint(
            allocator,
            "leanCertificate.fold must be \"fold-off\" or \"fold-on\", got \"{s}\"",
            .{cert.fold},
        ));
    } else if (options.expected_fold) |exp| {
        if (exp.len > 0 and !std.mem.eql(u8, cert.fold, exp)) {
            try res.reasons.append(allocator, try std.fmt.allocPrint(
                allocator,
                "leanCertificate.fold expected \"{s}\", got \"{s}\"",
                .{ exp, cert.fold },
            ));
        }
    }

    if (cert.compiler_axioms != 0) {
        try res.reasons.append(allocator, try std.fmt.allocPrint(
            allocator,
            "leanCertificate.compilerAxioms must be 0, got {d}",
            .{cert.compiler_axioms},
        ));
    }

    if (cert.native_decide_in_tcb) {
        try res.reasons.append(allocator, try allocator.dupe(u8, "leanCertificate.nativeDecideInTCB must be false, got true"));
    }

    if (computeArtifactScriptSha256(allocator, artifact.script)) |sha| {
        res.computed_script_sha256 = sha;
    } else |_| {
        try res.reasons.append(allocator, try allocator.dupe(u8, "artifact.script must be an even-length hex string"));
    }

    if (cert.script_sha256) |sha| {
        if (!isLowerHex64(sha)) {
            try res.reasons.append(allocator, try std.fmt.allocPrint(
                allocator,
                "leanCertificate.scriptSha256 must be a 64-character lowercase hex digest, got \"{s}\"",
                .{sha},
            ));
        } else if (res.computed_script_sha256) |comp| {
            if (!std.mem.eql(u8, sha, &comp)) {
                try res.reasons.append(allocator, try std.fmt.allocPrint(
                    allocator,
                    "leanCertificate.scriptSha256 mismatch: certificate has {s}, artifact.script hashes to {s}",
                    .{ sha, comp },
                ));
            }
        }
    } else if (options.require_script_sha256) {
        try res.reasons.append(allocator, try allocator.dupe(u8, "leanCertificate.scriptSha256 is required but missing"));
    }

    res.scope = if (std.mem.eql(u8, cert.deployment, "direct")) "direct" else "template";
    res.valid = res.reasons.items.len == 0;
    return res;
}

fn classifyCoverageLevel(
    allocator: std.mem.Allocator,
    artifact: *const RunarArtifact,
    deployment: []const u8,
    final_locking_script: []const u8,
) !DeployedCoverageLevel {
    if (!std.mem.eql(u8, deployment, "direct")) return .template;
    const cert_lower = try std.ascii.allocLowerString(allocator, artifact.script);
    defer allocator.free(cert_lower);
    if (std.mem.eql(u8, final_locking_script, cert_lower)) return .deployed_exact;
    if (artifact.state_fields.len > 0) {
        const prefix = try std.fmt.allocPrint(allocator, "{s}6a", .{cert_lower});
        defer allocator.free(prefix);
        if (std.mem.startsWith(u8, final_locking_script, prefix)) return .direct_stateful_prefix;
    }
    return .direct_stateless;
}

pub fn verifyContractInstance(
    allocator: std.mem.Allocator,
    contract: *const RunarContract,
    options: VerifyLeanCertificateOptions,
) !DeployedLockingScriptVerificationResult {
    var base_opts = options;
    if (options.require_exact_locking_script) base_opts.require_direct = true;
    var base = try verifyLeanCertificate(allocator, contract.artifact, base_opts);
    errdefer base.deinit();

    var res = DeployedLockingScriptVerificationResult{
        .allocator = allocator,
        .valid = base.valid,
        .reasons = base.reasons,
        .computed_script_sha256 = base.computed_script_sha256,
        .scope = base.scope,
        .template_matched = base.valid,
    };
    base.reasons = .empty;
    errdefer res.deinit();

    if (base.valid) {
        if (contract.artifact.lean_certificate) |cert| {
            const raw_hex = try contract.getLockingScript();
            defer contract.allocator.free(raw_hex);
            const final_lower = try std.ascii.allocLowerString(allocator, raw_hex);
            res.final_locking_script = final_lower;
            res.final_locking_script_sha256 = computeArtifactScriptSha256(allocator, final_lower) catch null;
            const level = try classifyCoverageLevel(allocator, contract.artifact, cert.deployment, final_lower);
            res.coverage_level = level;
            res.exact_locking_script_covered = level == .deployed_exact;
            const stateful_allowed = options.allow_stateful_op_return_suffix and level == .direct_stateful_prefix;
            if (options.require_exact_locking_script and !res.exact_locking_script_covered and !stateful_allowed) {
                try res.reasons.append(allocator, try std.fmt.allocPrint(
                    allocator,
                    "deployed locking script (coverageLevel={s}) differs from certified template artifact.script",
                    .{level.asStr()},
                ));
                res.valid = false;
            }
        }
    }

    return res;
}

pub const BuildLeanDeployedVerifySpecOptions = struct {
    name: ?[]const u8 = null,
    deployed_hex: ?[]const u8 = null,
    ir_json: ?[]const u8 = null,
};

fn unwrapFixedArrayLeafZig(ty: []const u8) []const u8 {
    var cur = std.mem.trim(u8, ty, " \t\r\n");
    while (std.mem.startsWith(u8, cur, "FixedArray<") and std.mem.endsWith(u8, cur, ">")) {
        const inner = cur["FixedArray<".len .. cur.len - 1];
        var depth: i32 = 0;
        var split_at: ?usize = null;
        var i: usize = inner.len;
        while (i > 0) {
            i -= 1;
            const ch = inner[i];
            if (ch == '>') depth += 1 else if (ch == '<') depth -= 1 else if (ch == ',' and depth == 0) {
                split_at = i;
                break;
            }
        }
        const k = split_at orelse break;
        cur = std.mem.trim(u8, inner[0..k], " \t\r\n");
    }
    return cur;
}

fn writeJsonString(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |c| {
        switch (c) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            else => try out.append(allocator, c),
        }
    }
    try out.append(allocator, '"');
}

fn writeStateValueJson(
    allocator: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    val: sdk_types.StateValue,
    leaf_ty: []const u8,
) !bool {
    switch (val) {
        .array_value => |items| {
            try out.append(allocator, '[');
            for (items, 0..) |it, idx| {
                if (idx > 0) try out.append(allocator, ',');
                if (!try writeStateValueJson(allocator, out, it, leaf_ty)) return false;
            }
            try out.append(allocator, ']');
            return true;
        },
        .int => |n| {
            if (!std.mem.eql(u8, leaf_ty, "bigint")) return false;
            const s = try std.fmt.allocPrint(allocator, "{d}", .{n});
            defer allocator.free(s);
            try writeJsonString(allocator, out, s);
            return true;
        },
        .big_int => |s| {
            if (!std.mem.eql(u8, leaf_ty, "bigint")) return false;
            try writeJsonString(allocator, out, s);
            return true;
        },
        .boolean => |b| {
            if (!std.mem.eql(u8, leaf_ty, "boolean")) return false;
            try out.appendSlice(allocator, if (b) "true" else "false");
            return true;
        },
        .bytes => |s| {
            if (std.mem.eql(u8, leaf_ty, "bigint") or std.mem.eql(u8, leaf_ty, "boolean")) return false;
            const lower = try std.ascii.allocLowerString(allocator, s);
            defer allocator.free(lower);
            try writeJsonString(allocator, out, lower);
            return true;
        },
        else => return false,
    }
}

/// Refuse text that is not exactly one JSON object, without repeated keys. The
/// spec builder splices it in verbatim, so anything after the object would
/// become fields of the spec itself.
fn requireSingleJsonObject(allocator: std.mem.Allocator, text: []const u8) !void {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, text, .{
        .duplicate_field_behavior = .@"error",
    }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidIrJson,
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidIrJson;
}

/// Wave 89: Build the exact JSON string consumed by Lean's `runarVerify --verify-deployed <spec.json>`.
/// `options.ir_json` must be one JSON object, else `error.InvalidIrJson`.
/// Caller owns the returned slice and must free it with `allocator.free`.
pub fn buildLeanDeployedVerifySpecJson(
    allocator: std.mem.Allocator,
    contract: *const RunarContract,
    constructor_args: []const sdk_types.StateValue,
    options: BuildLeanDeployedVerifySpecOptions,
) ![]u8 {
    const artifact = contract.artifact;
    const raw_deployed = try contract.getLockingScript();
    defer contract.allocator.free(raw_deployed);
    const computed_deployed = try std.ascii.allocLowerString(allocator, raw_deployed);
    defer allocator.free(computed_deployed);

    const raw_code_part = try contract.getCodePartHex();
    defer contract.allocator.free(raw_code_part);
    const code_part_hex = try std.ascii.allocLowerString(allocator, raw_code_part);
    defer allocator.free(code_part_hex);

    const deployed_hex = if (options.deployed_hex) |ov|
        try std.ascii.allocLowerString(allocator, ov)
    else
        try allocator.dupe(u8, computed_deployed);
    defer allocator.free(deployed_hex);

    const tpl_hex = try std.ascii.allocLowerString(allocator, artifact.script);
    defer allocator.free(tpl_hex);

    var state_hex: ?[]const u8 = null;
    if (computed_deployed.len > code_part_hex.len + 2 and
        std.mem.startsWith(u8, computed_deployed, code_part_hex) and
        std.mem.eql(u8, computed_deployed[code_part_hex.len .. code_part_hex.len + 2], "6a"))
    {
        state_hex = computed_deployed[code_part_hex.len + 2 ..];
    }

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);

    try out.appendSlice(allocator, "{\"name\":");
    try writeJsonString(allocator, &out, options.name orelse artifact.contract_name);
    try out.appendSlice(allocator, ",\"templateHex\":");
    try writeJsonString(allocator, &out, tpl_hex);
    try out.appendSlice(allocator, ",\"deployedHex\":");
    try writeJsonString(allocator, &out, deployed_hex);

    try out.appendSlice(allocator, ",\"constructorSlots\":[");
    var max_param_idx: i64 = @as(i64, @intCast(constructor_args.len)) - 1;
    for (artifact.constructor_slots, 0..) |s, i| {
        if (i > 0) try out.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"paramIndex\":{d},\"byteOffset\":{d}}}", .{ s.param_index, s.byte_offset });
        defer allocator.free(entry);
        try out.appendSlice(allocator, entry);
        if (s.param_index > max_param_idx) max_param_idx = s.param_index;
    }
    try out.appendSlice(allocator, "],\"codeSepIndexSlots\":[");
    for (artifact.code_sep_index_slots, 0..) |s, i| {
        if (i > 0) try out.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"byteOffset\":{d},\"codeSepIndex\":{d}}}", .{ s.byte_offset, s.code_sep_index });
        defer allocator.free(entry);
        try out.appendSlice(allocator, entry);
    }
    try out.appendSlice(allocator, "],\"codePartLenSlots\":[");
    for (artifact.code_part_len_slots, 0..) |s, i| {
        if (i > 0) try out.append(allocator, ',');
        const entry = try std.fmt.allocPrint(allocator, "{{\"byteOffset\":{d}}}", .{s.byte_offset});
        defer allocator.free(entry);
        try out.appendSlice(allocator, entry);
    }
    try out.appendSlice(allocator, "],\"encodedConstructorArgs\":[");
    var arg_i: i64 = 0;
    while (arg_i <= max_param_idx) : (arg_i += 1) {
        if (arg_i > 0) try out.append(allocator, ',');
        const idx: usize = @intCast(arg_i);
        if (idx < constructor_args.len) {
            const enc = try sdk_state.encodeArg(allocator, constructor_args[idx]);
            defer allocator.free(enc);
            const enc_lower = try std.ascii.allocLowerString(allocator, enc);
            defer allocator.free(enc_lower);
            try writeJsonString(allocator, &out, enc_lower);
        } else {
            try writeJsonString(allocator, &out, "00");
        }
    }
    try out.append(allocator, ']');

    if (contract.inscription) |ins| {
        try out.appendSlice(allocator, ",\"inscription\":{\"contentType\":");
        try writeJsonString(allocator, &out, ins.content_type);
        try out.appendSlice(allocator, ",\"dataHex\":");
        const data_lower = try std.ascii.allocLowerString(allocator, ins.data);
        defer allocator.free(data_lower);
        try writeJsonString(allocator, &out, data_lower);
        try out.append(allocator, '}');
    }

    if (state_hex) |sh| {
        if (sh.len > 0) {
            try out.appendSlice(allocator, ",\"stateHex\":");
            try writeJsonString(allocator, &out, sh);
            if (artifact.state_fields.len > 0 and contract.state.len == artifact.state_fields.len) {
                var sv_buf: std.ArrayListUnmanaged(u8) = .empty;
                defer sv_buf.deinit(allocator);
                try sv_buf.append(allocator, '{');
                var all_ok = true;
                for (artifact.state_fields, 0..) |f, i| {
                    if (i > 0) try sv_buf.append(allocator, ',');
                    try writeJsonString(allocator, &sv_buf, f.name);
                    try sv_buf.append(allocator, ':');
                    const leaf_ty = if (f.fixed_array != null) unwrapFixedArrayLeafZig(f.type_name) else f.type_name;
                    if (!try writeStateValueJson(allocator, &sv_buf, contract.state[i], leaf_ty)) {
                        all_ok = false;
                        break;
                    }
                }
                try sv_buf.append(allocator, '}');
                if (all_ok) {
                    try out.appendSlice(allocator, ",\"stateFields\":[");
                    for (artifact.state_fields, 0..) |f, i| {
                        if (i > 0) try out.append(allocator, ',');
                        try out.appendSlice(allocator, "{\"name\":");
                        try writeJsonString(allocator, &out, f.name);
                        try out.appendSlice(allocator, ",\"type\":");
                        try writeJsonString(allocator, &out, f.type_name);
                        const idx_str = try std.fmt.allocPrint(allocator, ",\"index\":{d}", .{f.index});
                        defer allocator.free(idx_str);
                        try out.appendSlice(allocator, idx_str);
                        if (f.fixed_array) |fa| {
                            try out.appendSlice(allocator, ",\"fixedArray\":{\"elementType\":");
                            try writeJsonString(allocator, &out, fa.element_type);
                            const len_str = try std.fmt.allocPrint(allocator, ",\"length\":{d},\"syntheticNames\":[", .{fa.length});
                            defer allocator.free(len_str);
                            try out.appendSlice(allocator, len_str);
                            for (fa.synthetic_names, 0..) |sn, sni| {
                                if (sni > 0) try out.append(allocator, ',');
                                try writeJsonString(allocator, &out, sn);
                            }
                            try out.appendSlice(allocator, "]}");
                        }
                        try out.append(allocator, '}');
                    }
                    try out.appendSlice(allocator, "],\"stateValues\":");
                    try out.appendSlice(allocator, sv_buf.items);
                }
            }
        }
    }

    if (options.ir_json) |ir_raw| {
        const trimmed_ir = std.mem.trim(u8, ir_raw, " \t\r\n");
        if (trimmed_ir.len > 0) {
            try requireSingleJsonObject(allocator, trimmed_ir);
            try out.appendSlice(allocator, ",\"ir\":");
            try out.appendSlice(allocator, trimmed_ir);
        }
    }

    try out.append(allocator, '}');
    return out.toOwnedSlice(allocator);
}

test "buildLeanDeployedVerifySpecJson refuses ir_json that is not one JSON object" {
    const allocator = std.testing.allocator;
    var art = try RunarArtifact.fromJson(
        allocator,
        "{\"version\":\"runar-v0.4.4\",\"contractName\":\"T\",\"script\":\"51\",\"abi\":{\"constructor\":{\"params\":[]},\"methods\":[]}}",
    );
    defer art.deinit();
    var contract = try RunarContract.init(allocator, &art, &.{});
    defer contract.deinit();

    // Spliced in verbatim: key order, spacing and a large integer survive.
    const ir = "{\"b\": 123456789012345678901234567890, \"a\": [{}]}";
    const spec = try buildLeanDeployedVerifySpecJson(allocator, &contract, &.{}, .{ .ir_json = " " ++ ir ++ "\n" });
    defer allocator.free(spec);
    try std.testing.expect(std.mem.endsWith(u8, spec, ",\"ir\":" ++ ir ++ "}"));

    const refused = [_][]const u8{
        // Would add a second templateHex to the spec.
        "{},\"templateHex\":\"00\"",
        // Would end the spec early.
        "{}}",
        "{} {}",
        "{\"a\":1,\"a\":2}",
        "[]",
        "null",
        "{",
        "x",
    };
    for (refused) |text| {
        try std.testing.expectError(
            error.InvalidIrJson,
            buildLeanDeployedVerifySpecJson(allocator, &contract, &.{}, .{ .ir_json = text }),
        );
    }
}

test "shared lean-certificate-vectors.json parity" {
    const allocator = std.testing.allocator;
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "../../conformance/lean-certificate-vectors.json",
        allocator,
        .limited(1024 * 1024),
    );
    defer allocator.free(raw);
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, raw, .{});
    defer parsed.deinit();

    const vectors = parsed.value.object.get("vectors").?.array.items;
    try std.testing.expect(vectors.len > 0);

    for (vectors) |vec_val| {
        const vec = vec_val.object;
        const art_val = vec.get("artifact").?;
        const art_json = try std.json.Stringify.valueAlloc(allocator, art_val, .{});
        defer allocator.free(art_json);

        var art = try RunarArtifact.fromJson(allocator, art_json);
        defer art.deinit();

        var opts = VerifyLeanCertificateOptions{};
        if (vec.get("options")) |ov| {
            if (ov == .object) {
                if (ov.object.get("requireScriptSha256")) |v| {
                    if (v == .bool) opts.require_script_sha256 = v.bool;
                }
                if (ov.object.get("expectedFold")) |v| {
                    if (v == .string) opts.expected_fold = v.string;
                }
                if (ov.object.get("requireDirect")) |v| {
                    if (v == .bool) opts.require_direct = v.bool;
                }
            }
        }

        var res = try verifyLeanCertificate(allocator, &art, opts);
        defer res.deinit();

        const exp_valid = vec.get("expectValid").?.bool;
        try std.testing.expectEqual(exp_valid, res.valid);
        if (vec.get("expectScope")) |sc| {
            try std.testing.expectEqualStrings(sc.string, res.scope.?);
        }
    }
}

test "verifyContractInstance coverage levels" {
    const allocator = std.testing.allocator;
    const sha = try computeArtifactScriptSha256(allocator, "51");
    const art_json = try std.fmt.allocPrint(
        allocator,
        "{{\"version\":\"runar-v0.4.4\",\"contractName\":\"AlwaysTrue\",\"script\":\"51\",\"abi\":{{\"constructor\":{{\"params\":[]}},\"methods\":[]}},\"leanCertificate\":{{\"theorem\":\"RunarVerification.T\",\"deployment\":\"direct\",\"fold\":\"fold-off\",\"compilerAxioms\":0,\"nativeDecideInTCB\":false,\"scriptSha256\":\"{s}\"}}}}",
        .{sha},
    );
    defer allocator.free(art_json);
    var art = try RunarArtifact.fromJson(allocator, art_json);
    defer art.deinit();

    var contract = try RunarContract.init(allocator, &art, &.{});
    defer contract.deinit();

    var dep = try verifyContractInstance(allocator, &contract, .{ .require_exact_locking_script = true });
    defer dep.deinit();
    try std.testing.expect(dep.valid);
    try std.testing.expect(dep.exact_locking_script_covered);
    try std.testing.expectEqual(DeployedCoverageLevel.deployed_exact, dep.coverage_level.?);
}

test "buildLeanDeployedVerifySpecJson with FixedArray state (Wave 89)" {
    const allocator = std.testing.allocator;
    const art_json =
        \\{"version":"runar-v0.4.4","contractName":"SampleGrid","parentClass":"StatefulSmartContract","script":"00ab000400000000819c6951","abi":{"constructor":{"params":[{"name":"tag","type":"ByteString"}]},"methods":[]},"constructorSlots":[{"paramIndex":0,"byteOffset":0}],"codeSepIndexSlots":[{"byteOffset":2,"codeSepIndex":1}],"codePartLenSlots":[{"byteOffset":4}],"stateFields":[{"name":"grid","type":"FixedArray<FixedArray<bigint, 2>, 2>","index":1,"initialValue":[[1,2],[3,4]],"fixedArray":{"elementType":"FixedArray<bigint, 2>","length":2,"syntheticNames":["grid__0","grid__1","grid__2","grid__3"]}}]}
    ;
    var art = try RunarArtifact.fromJson(allocator, art_json);
    defer art.deinit();

    const ctor_args = [_]sdk_types.StateValue{.{ .bytes = "aabbcc" }};
    var contract = try RunarContract.init(allocator, &art, &ctor_args);
    defer contract.deinit();

    const spec_json = try buildLeanDeployedVerifySpecJson(allocator, &contract, &ctor_args, .{});
    defer allocator.free(spec_json);

    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, spec_json, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try std.testing.expectEqualStrings("00ab000400000000819c6951", obj.get("templateHex").?.string);
    try std.testing.expectEqualStrings("03aabbcc", obj.get("encodedConstructorArgs").?.array.items[0].string);
    try std.testing.expectEqualStrings(
        "0100000000000000020000000000000003000000000000000400000000000000",
        obj.get("stateHex").?.string,
    );
    const grid_val = obj.get("stateValues").?.object.get("grid").?.array.items;
    try std.testing.expectEqual(@as(usize, 2), grid_val.len);
    try std.testing.expectEqualStrings("1", grid_val[0].array.items[0].string);
    try std.testing.expectEqualStrings("4", grid_val[1].array.items[1].string);

    // Wave 100: Live end-to-end check against Lean `runarVerify --verify-deployed` when RUNAR_VERIFY_BIN is set.
    const require_lean = if (std.testing.environ.getPosix("RUNAR_REQUIRE_LEAN_VERIFY")) |v|
        std.mem.eql(u8, v, "1")
    else
        false;
    const bin_opt = std.testing.environ.getPosix("RUNAR_VERIFY_BIN");
    if (require_lean and bin_opt == null) {
        return error.MissingRunarVerifyBin;
    }
    if (bin_opt) |bin| {
        const io = std.testing.io;
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();

        // 1. SampleGrid assembly-only verification
        try tmp.dir.writeFile(io, .{ .sub_path = "sample-grid.json", .data = spec_json });
        const spec_path = try tmp.dir.realPathFileAlloc(io, "sample-grid.json", allocator);
        defer allocator.free(spec_path);

        const grid_res = try std.process.run(allocator, io, .{
            .argv = &.{ bin, "--allow-assembly-only", "--json", "--verify-deployed", spec_path },
            .stderr_limit = .limited(4 * 1024 * 1024),
            .stdout_limit = .limited(4 * 1024 * 1024),
        });
        defer allocator.free(grid_res.stdout);
        defer allocator.free(grid_res.stderr);
        const grid_ok = switch (grid_res.term) {
            .exited => |code| code == 0,
            else => false,
        };
        try std.testing.expect(grid_ok);
        try std.testing.expect(std.mem.indexOf(u8, grid_res.stdout, "\"ok\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, grid_res.stdout, "\"deployedByteMatch\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, grid_res.stdout, "\"assemblyMatch\":true") != null);

        // 2. Tampered deployedHex must fail
        const raw_dep = obj.get("deployedHex").?.string;
        const tampered_dep = try std.fmt.allocPrint(allocator, "{s}51", .{raw_dep});
        defer allocator.free(tampered_dep);
        const tampered_json = try buildLeanDeployedVerifySpecJson(allocator, &contract, &ctor_args, .{
            .deployed_hex = tampered_dep,
        });
        defer allocator.free(tampered_json);
        try tmp.dir.writeFile(io, .{ .sub_path = "sample-grid-tampered.json", .data = tampered_json });
        const tampered_path = try tmp.dir.realPathFileAlloc(io, "sample-grid-tampered.json", allocator);
        defer allocator.free(tampered_path);

        const tamp_res = try std.process.run(allocator, io, .{
            .argv = &.{ bin, "--allow-assembly-only", "--json", "--verify-deployed", tampered_path },
            .stderr_limit = .limited(4 * 1024 * 1024),
            .stdout_limit = .limited(4 * 1024 * 1024),
        });
        defer allocator.free(tamp_res.stdout);
        defer allocator.free(tamp_res.stderr);
        const tamp_exited_zero = switch (tamp_res.term) {
            .exited => |code| code == 0,
            else => false,
        };
        try std.testing.expect(!tamp_exited_zero);

        // 3. Full IR + universal parametric-ctor + Wave 98 path-static BSV certification on basic-p2pkh
        const ir_raw = try std.Io.Dir.cwd().readFileAlloc(
            io,
            "../../conformance/tests/basic-p2pkh/expected-ir.json",
            allocator,
            .limited(4 * 1024 * 1024),
        );
        defer allocator.free(ir_raw);
        const hex_raw = try std.Io.Dir.cwd().readFileAlloc(
            io,
            "../../conformance/tests/basic-p2pkh/expected-script.hex",
            allocator,
            .limited(1024 * 1024),
        );
        defer allocator.free(hex_raw);
        const tpl_hex = std.mem.trim(u8, hex_raw, " \t\r\n");
        const p2pkh_art_json = try std.fmt.allocPrint(
            allocator,
            "{{\"version\":\"runar-v0.4.4\",\"contractName\":\"P2PKH\",\"script\":\"{s}\",\"abi\":{{\"constructor\":{{\"params\":[{{\"name\":\"pubKeyHash\",\"type\":\"Addr\"}}]}},\"methods\":[]}},\"constructorSlots\":[{{\"paramIndex\":0,\"byteOffset\":2}}]}}",
            .{tpl_hex},
        );
        defer allocator.free(p2pkh_art_json);
        var p2pkh_art = try RunarArtifact.fromJson(allocator, p2pkh_art_json);
        defer p2pkh_art.deinit();

        const pkh_args = [_]sdk_types.StateValue{.{ .bytes = "1111111111111111111111111111111111111111" }};
        var p2pkh_contract = try RunarContract.init(allocator, &p2pkh_art, &pkh_args);
        defer p2pkh_contract.deinit();

        const p2pkh_spec_json = try buildLeanDeployedVerifySpecJson(allocator, &p2pkh_contract, &pkh_args, .{
            .ir_json = ir_raw,
        });
        defer allocator.free(p2pkh_spec_json);
        try tmp.dir.writeFile(io, .{ .sub_path = "p2pkh.json", .data = p2pkh_spec_json });
        const p2pkh_path = try tmp.dir.realPathFileAlloc(io, "p2pkh.json", allocator);
        defer allocator.free(p2pkh_path);

        const p2pkh_res = try std.process.run(allocator, io, .{
            .argv = &.{ bin, "--json", "--verify-deployed", p2pkh_path },
            .stderr_limit = .limited(4 * 1024 * 1024),
            .stdout_limit = .limited(4 * 1024 * 1024),
        });
        defer allocator.free(p2pkh_res.stdout);
        defer allocator.free(p2pkh_res.stderr);
        const p2pkh_ok = switch (p2pkh_res.term) {
            .exited => |code| code == 0,
            else => false,
        };
        try std.testing.expect(p2pkh_ok);
        try std.testing.expect(std.mem.indexOf(u8, p2pkh_res.stdout, "\"ok\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, p2pkh_res.stdout, "\"templateVerified\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, p2pkh_res.stdout, "\"verificationScope\":\"bound-program-and-assembly\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, p2pkh_res.stdout, "compileHexSafe_complete_cf_acceptAgreesClean") != null);
        try std.testing.expect(std.mem.indexOf(u8, p2pkh_res.stdout, "\"staticBsvAligned\":true") != null);
    }
}
