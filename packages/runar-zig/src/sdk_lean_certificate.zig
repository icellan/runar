const std = @import("std");
const sdk_types = @import("sdk_types.zig");
const sdk_contract = @import("sdk_contract.zig");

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

    const valid_dep = std.mem.eql(u8, cert.deployment, "direct") or std.mem.eql(u8, cert.deployment, "canonical-ctor");
    if (!valid_dep) {
        try res.reasons.append(allocator, try std.fmt.allocPrint(
            allocator,
            "leanCertificate.deployment must be \"direct\" or \"canonical-ctor\", got \"{s}\"",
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
