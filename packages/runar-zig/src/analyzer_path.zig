// Path enumeration + per-path analysis (spec §7).

const std = @import("std");
const types = @import("analyzer_types.zig");
const stack_mod = @import("analyzer_stack.zig");

const Opcode = types.Opcode;
const Finding = types.Finding;
const Code = types.Code;
const ExecutionPath = types.ExecutionPath;

const MAX_PATHS: usize = 256;

const Branch = struct {
    if_index: usize,
    else_index: i64, // -1 if absent
    endif_index: usize,
    is_notif: bool,
};

pub const PathAnalysisResult = struct {
    paths: []ExecutionPath,
    findings: []Finding,

    pub fn deinit(self: PathAnalysisResult, allocator: std.mem.Allocator) void {
        for (self.paths) |p| p.deinit(allocator);
        allocator.free(self.paths);
        for (self.findings) |f| f.deinit(allocator);
        allocator.free(self.findings);
    }
};

/// Spec §7. Caller owns returned slices + their owned strings.
pub fn analyzePaths(allocator: std.mem.Allocator, all: []const Opcode) !PathAnalysisResult {
    const ops = all[0..topLevelReturnEnd(all)];
    const data = try collectLinearOpcodes(allocator, all[ops.len..]);
    defer allocator.free(data);
    var findings = std.ArrayList(Finding).empty;
    errdefer {
        for (findings.items) |f| f.deinit(allocator);
        findings.deinit(allocator);
    }

    // ── Phase 1: structural matching ───────────────────────────────────
    var frames = std.ArrayList(Branch).empty;
    defer frames.deinit(allocator);
    var branches = std.ArrayList(Branch).empty;
    defer branches.deinit(allocator);
    var has_structural_error = false;

    for (ops, 0..) |op, i| {
        if (op.opcode == 0x63 or op.opcode == 0x64) {
            try frames.append(allocator, .{
                .if_index = i,
                .else_index = -1,
                .endif_index = 0,
                .is_notif = (op.opcode == 0x64),
            });
        } else if (op.opcode == 0x67) {
            if (frames.items.len == 0) {
                const msg = try allocator.dupe(u8, "OP_ELSE without matching OP_IF");
                try findings.append(allocator, Finding{
                    .severity = Code.UNBALANCED_IF_ENDIF.severity(),
                    .code = .UNBALANCED_IF_ENDIF,
                    .message = msg,
                    .offset = op.offset,
                    .opcode = try allocator.dupe(u8, op.name),
                });
                has_structural_error = true;
            } else {
                frames.items[frames.items.len - 1].else_index = @intCast(i);
            }
        } else if (op.opcode == 0x68) {
            if (frames.items.len == 0) {
                const msg = try allocator.dupe(u8, "OP_ENDIF without matching OP_IF");
                try findings.append(allocator, Finding{
                    .severity = Code.UNBALANCED_IF_ENDIF.severity(),
                    .code = .UNBALANCED_IF_ENDIF,
                    .message = msg,
                    .offset = op.offset,
                    .opcode = try allocator.dupe(u8, op.name),
                });
                has_structural_error = true;
            } else {
                var top = frames.items[frames.items.len - 1];
                top.endif_index = i;
                _ = frames.pop();
                try branches.append(allocator, top);
            }
        }
    }
    // Any remaining frames → unclosed IF/NOTIF.
    for (frames.items) |fr| {
        has_structural_error = true;
        const if_op = ops[fr.if_index];
        const msg = try std.fmt.allocPrint(
            allocator,
            "{s} at offset {d} has no matching OP_ENDIF",
            .{ if_op.name, if_op.offset },
        );
        try findings.append(allocator, Finding{
            .severity = Code.UNBALANCED_IF_ENDIF.severity(),
            .code = .UNBALANCED_IF_ENDIF,
            .message = msg,
            .offset = if_op.offset,
            .opcode = try allocator.dupe(u8, if_op.name),
        });
    }

    if (has_structural_error) {
        return PathAnalysisResult{
            .paths = &[_]ExecutionPath{},
            .findings = try findings.toOwnedSlice(allocator),
        };
    }

    // ── Phase 2: collect IF/NOTIF source-order indices ────────────────
    var if_indices = std.ArrayList(usize).empty;
    defer if_indices.deinit(allocator);
    for (ops, 0..) |op, i| {
        if (op.opcode == 0x63 or op.opcode == 0x64) try if_indices.append(allocator, i);
    }
    const num_branches: u32 = @intCast(if_indices.items.len);

    // ── Phase 3: paths ─────────────────────────────────────────────────
    var paths = std.ArrayList(ExecutionPath).empty;
    errdefer {
        for (paths.items) |p| p.deinit(allocator);
        paths.deinit(allocator);
    }

    if (num_branches == 0) {
        // Linear path.
        const desc = try allocator.dupe(u8, "linear (no branches)");
        const choices = try allocator.alloc(bool, 0);
        const collected = try collectLinearOpcodes(allocator, ops);
        defer allocator.free(collected);
        const linres = try analyzePathStack(allocator, collected, data);
        // Attach linres.findings with path field set.
        try appendPathFindings(allocator, &findings, linres, desc);
        defer allocator.free(linres.findings); // findings transferred individually
        // Unconditional success check.
        try maybeAppendUnconditionallySucceeds(allocator, &findings, collected, desc);
        try paths.append(allocator, ExecutionPath{
            .id = 0,
            .description = desc,
            .branch_choices = choices,
            .reachable = true,
            .has_check_sig = computeHasCheckSig(collected),
            .stack_depth_at_end = linres.depth,
        });
    } else {
        // Spec v1.2 §5.1: render symbolically when 2^num_branches
        // overflows the canonical TS reference's safe-integer range.
        const LARGE_BRANCH_THRESHOLD: u32 = 53;
        const use_exact_count: bool = num_branches < LARGE_BRANCH_THRESHOLD;
        const num_paths: usize = blk: {
            if (use_exact_count) {
                const exact: u64 = @as(u64, 1) << @as(u6, @intCast(num_branches));
                break :blk @min(@as(usize, @intCast(exact)), MAX_PATHS);
            } else {
                break :blk MAX_PATHS;
            }
        };

        const truncated: bool = blk: {
            if (use_exact_count) {
                const exact: u64 = @as(u64, 1) << @as(u6, @intCast(num_branches));
                break :blk exact > MAX_PATHS;
            } else {
                break :blk true;
            }
        };

        if (truncated) {
            const msg = if (use_exact_count) blk: {
                const exact: u64 = @as(u64, 1) << @as(u6, @intCast(num_branches));
                break :blk try std.fmt.allocPrint(
                    allocator,
                    "Script has {d} branch points (2^{d} = {d} paths); analysis truncated to the first 256. Consider reducing branching or splitting the contract into smaller spending paths.",
                    .{ num_branches, num_branches, exact },
                );
            } else try std.fmt.allocPrint(
                allocator,
                "Script has {d} branch points (more than 2^{d} paths); analysis truncated to the first 256. Consider reducing branching or splitting the contract into smaller spending paths.",
                .{ num_branches, LARGE_BRANCH_THRESHOLD },
            );
            try findings.append(allocator, Finding{
                .severity = Code.PATHS_TRUNCATED.severity(),
                .code = .PATHS_TRUNCATED,
                .message = msg,
            });
        }

        const skip_to = try skipTargets(allocator, ops, branches.items);
        defer allocator.free(skip_to);
        var combo: u32 = 0;
        while (combo < num_paths) : (combo += 1) {
            const choices = try allocator.alloc(bool, num_branches);
            errdefer allocator.free(choices);
            var b: u32 = 0;
            while (b < num_branches) : (b += 1) {
                // `combo` is bounded by MAX_PATHS = 256, so bits at
                // positions >= 8 are mathematically always 0. Clamp to
                // b < 31 to match the canonical TS reference, where JS
                // `>>` would otherwise mask the shift count to 5 bits
                // and wrap.
                if (b < 31) {
                    const shift: u5 = @intCast(b);
                    choices[b] = ((combo >> shift) & 1) == 1;
                } else {
                    choices[b] = false;
                }
            }
            const desc = try formatPathDescription(allocator, ops, if_indices.items, choices);
            errdefer allocator.free(desc);
            const collected = try collectBranchedOpcodes(allocator, ops, skip_to, choices);
            defer allocator.free(collected);
            const linres = try analyzePathStack(allocator, collected, data);
            try appendPathFindings(allocator, &findings, linres, desc);
            allocator.free(linres.findings);
            try maybeAppendUnconditionallySucceeds(allocator, &findings, collected, desc);
            try paths.append(allocator, ExecutionPath{
                .id = @intCast(combo),
                .description = desc,
                .branch_choices = choices,
                .reachable = true,
                .has_check_sig = computeHasCheckSig(collected),
                .stack_depth_at_end = linres.depth,
            });
        }
    }

    // ── Phase 4: INCONSISTENT_BRANCH_DEPTH per balanced branch ────────
    for (branches.items) |br| {
        const endif_op = ops[br.endif_index];
        if (br.else_index < 0) {
            // No-ELSE form: flat delta of body (if_index+1, endif_index).
            const delta_opt = flatDelta(ops, br.if_index + 1, br.endif_index);
            if (delta_opt) |delta| {
                if (delta != 0) {
                    const msg = try std.fmt.allocPrint(
                        allocator,
                        "OP_IF body has net stack delta {d}; without an OP_ELSE the depth after OP_ENDIF depends on the branch condition",
                        .{delta},
                    );
                    try findings.append(allocator, Finding{
                        .severity = Code.INCONSISTENT_BRANCH_DEPTH.severity(),
                        .code = .INCONSISTENT_BRANCH_DEPTH,
                        .message = msg,
                        .offset = endif_op.offset,
                        .opcode = try allocator.dupe(u8, "OP_ENDIF"),
                    });
                }
            }
        } else {
            const else_idx: usize = @intCast(br.else_index);
            const then_delta_opt = flatDelta(ops, br.if_index + 1, else_idx);
            const else_delta_opt = flatDelta(ops, else_idx + 1, br.endif_index);
            if (then_delta_opt) |t_delta| {
                if (else_delta_opt) |e_delta| {
                    if (t_delta != e_delta) {
                        const msg = try std.fmt.allocPrint(
                            allocator,
                            "IF/ELSE branches leave different stack depths (THEN: {d}, ELSE: {d}) — code after OP_ENDIF will see a depth that depends on which branch ran",
                            .{ t_delta, e_delta },
                        );
                        try findings.append(allocator, Finding{
                            .severity = Code.INCONSISTENT_BRANCH_DEPTH.severity(),
                            .code = .INCONSISTENT_BRANCH_DEPTH,
                            .message = msg,
                            .offset = endif_op.offset,
                            .opcode = try allocator.dupe(u8, "OP_ENDIF"),
                        });
                    }
                }
            }
        }
    }

    return PathAnalysisResult{
        .paths = try paths.toOwnedSlice(allocator),
        .findings = try findings.toOwnedSlice(allocator),
    };
}

/// Index just past a top-level OP_RETURN, or `ops.len`. That OP_RETURN ends
/// execution: what follows is data the parser read as opcodes (spec §7.1). The
/// depth rule is the one Bitcoin SV nodes chunk a script by.
fn topLevelReturnEnd(ops: []const Opcode) usize {
    var depth: i64 = 0;
    for (ops, 0..) |op, i| {
        switch (op.opcode) {
            0x6a => if (depth == 0) return i + 1,
            0x63...0x66 => depth += 1, // OP_IF, OP_NOTIF, OP_VERIF, OP_VERNOTIF
            0x68 => depth -= 1,
            else => {},
        }
    }
    return ops.len;
}

/// Stack analysis of a path's opcodes followed by the data after a top-level
/// OP_RETURN, which is reported as unreachable.
fn analyzePathStack(allocator: std.mem.Allocator, collected: []const Opcode, data: []const Opcode) !stack_mod.LinearResult {
    const both = try std.mem.concat(allocator, Opcode, &.{ collected, data });
    defer allocator.free(both);
    return stack_mod.analyzeStackLinear(allocator, both, 0);
}

/// Collect linear opcodes — strip IF/NOTIF/ELSE/ENDIF.
fn collectLinearOpcodes(allocator: std.mem.Allocator, ops: []const Opcode) ![]Opcode {
    var out = std.ArrayList(Opcode).empty;
    errdefer out.deinit(allocator);
    for (ops) |op| {
        switch (op.opcode) {
            0x63, 0x64, 0x67, 0x68 => {},
            else => try out.append(allocator, op), // Shallow copy — caller doesn't deinit individuals.
        }
    }
    return try out.toOwnedSlice(allocator);
}

/// Collect opcodes executed under given branch choices (spec §7.4).
///
/// **Choice indexing**: matches the TS reference's running-counter
/// semantics — the k-th IF *encountered during the walk* binds to
/// choices[k], NOT the k-th IF in source order. This differs from the
/// path-description format, which always lists all source-order IFs
/// (`formatPathDescription`). When an outer IF is false, its inner IFs
/// are skipped without consuming choices, so subsequent IFs that ARE
/// encountered (e.g. in the outer ELSE body) get choices[1], [2], ...
/// rather than their source-order index. Spec §7.4 is ambiguous; the
/// goldens (stateful-counter, auction) require this interpretation.
fn collectBranchedOpcodes(
    allocator: std.mem.Allocator,
    ops: []const Opcode,
    skip_to: []const usize,
    choices: []const bool,
) ![]Opcode {
    var out = std.ArrayList(Opcode).empty;
    errdefer out.deinit(allocator);

    var counter: usize = 0;
    var i: usize = 0;
    while (i < ops.len) {
        switch (ops[i].opcode) {
            0x63, 0x64 => {
                const choice = if (counter < choices.len) choices[counter] else true;
                counter += 1;
                i = if (choice) i + 1 else skip_to[i];
            },
            // Only a THEN body that ran leads here, so its ELSE body is skipped.
            0x67 => i = skip_to[i],
            0x68 => i += 1,
            else => {
                try out.append(allocator, ops[i]);
                i += 1;
            },
        }
    }
    return try out.toOwnedSlice(allocator);
}

/// Where the walk goes when it does not simply step to the next opcode: from an
/// IF/NOTIF not taken, past its ELSE or, with none, its ENDIF; from an ELSE
/// reached at the end of a THEN body, past the ENDIF. Caller owns the slice.
fn skipTargets(allocator: std.mem.Allocator, ops: []const Opcode, branches: []const Branch) ![]usize {
    const skip_to = try allocator.alloc(usize, ops.len);
    for (skip_to, 0..) |*target, i| target.* = i + 1;
    for (branches) |br| {
        skip_to[br.if_index] = br.endif_index + 1;
        if (br.else_index >= 0) {
            const else_index: usize = @intCast(br.else_index);
            skip_to[br.if_index] = else_index + 1;
            skip_to[else_index] = br.endif_index + 1;
        }
    }
    return skip_to;
}

fn formatPathDescription(
    allocator: std.mem.Allocator,
    ops: []const Opcode,
    if_indices: []const usize,
    choices: []const bool,
) ![]u8 {
    var buf = std.ArrayList(u8).empty;
    errdefer buf.deinit(allocator);
    for (if_indices, 0..) |op_i, k| {
        if (k > 0) try buf.appendSlice(allocator, " -> ");
        const op = ops[op_i];
        const label: []const u8 = if (op.opcode == 0x64) "NOTIF" else "IF";
        const choice = if (k < choices.len) choices[k] else true;
        const choice_str: []const u8 = if (choice) "true" else "false";
        const piece = try std.fmt.allocPrint(allocator, "{s}[{s}] at {d}", .{ label, choice_str, op.offset });
        defer allocator.free(piece);
        try buf.appendSlice(allocator, piece);
    }
    return try buf.toOwnedSlice(allocator);
}

fn computeHasCheckSig(ops: []const Opcode) bool {
    for (ops) |op| {
        switch (op.opcode) {
            0xac, 0xad, 0xae, 0xaf => return true,
            else => {},
        }
    }
    return false;
}

fn appendPathFindings(
    allocator: std.mem.Allocator,
    findings: *std.ArrayList(Finding),
    linres: stack_mod.LinearResult,
    path_desc: []const u8,
) !void {
    for (linres.findings) |f| {
        // Take ownership of f's fields; attach path.
        try findings.append(allocator, Finding{
            .severity = f.severity,
            .code = f.code,
            .message = f.message,
            .offset = f.offset,
            .opcode = f.opcode,
            .path = try allocator.dupe(u8, path_desc),
        });
    }
}

fn maybeAppendUnconditionallySucceeds(
    allocator: std.mem.Allocator,
    findings: *std.ArrayList(Finding),
    ops: []const Opcode,
    path_desc: []const u8,
) !void {
    if (ops.len == 0) return;
    for (ops) |op| {
        switch (op.opcode) {
            0x69, 0x6a, 0x88, 0x9d, 0xac, 0xad, 0xae, 0xaf => return,
            else => {},
        }
    }
    const msg = try allocator.dupe(u8, "Execution path has no verification opcode — any unlocking input will satisfy it");
    try findings.append(allocator, Finding{
        .severity = Code.UNCONDITIONALLY_SUCCEEDS.severity(),
        .code = .UNCONDITIONALLY_SUCCEEDS,
        .message = msg,
        .path = try allocator.dupe(u8, path_desc),
    });
}

fn flatDelta(ops: []const Opcode, start: usize, end: usize) ?i64 {
    var d: i64 = 0;
    var i = start;
    while (i < end) : (i += 1) {
        const op = ops[i];
        if (op.opcode == 0x63 or op.opcode == 0x64) return null;
        if (op.opcode == 0x67 or op.opcode == 0x68) continue;
        const eff = stack_mod.stackEffect(op);
        d += @as(i64, eff.pushes) - @as(i64, eff.pops);
    }
    return d;
}

test "linear path produced for branchless script" {
    const a = std.testing.allocator;
    const parser = @import("analyzer_script_parser.zig");
    const ops = try parser.parseScript(a, "76a90088ac");
    defer {
        for (ops) |op| op.deinit(a);
        a.free(ops);
    }
    const result = try analyzePaths(a, ops);
    defer result.deinit(a);
    try std.testing.expectEqual(@as(usize, 1), result.paths.len);
    try std.testing.expectEqualStrings("linear (no branches)", result.paths[0].description);
    try std.testing.expectEqual(@as(usize, 0), result.findings.len);
}

// F-0417: collecting a path's opcodes recursed once per nested OP_IF.
// Proves: OP_IF OP_ELSE nested 20000 deep is analyzed, and the two paths that
// differ in their first choice end at the right depths.
test "deeply nested branches do not overflow the stack" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const parser = @import("analyzer_script_parser.zig");
    var hex = std.ArrayList(u8).empty;
    for (0..20_000) |_| try hex.appendSlice(a, "6367");
    try hex.appendSlice(a, "51");
    for (0..20_000) |_| try hex.appendSlice(a, "68");
    const ops = try parser.parseScript(a, hex.items);
    const result = try analyzePaths(a, ops);
    try std.testing.expectEqual(@as(usize, 256), result.paths.len);
    try std.testing.expectEqual(@as(i64, 1), @as(i64, result.paths[0].stack_depth_at_end));
    try std.testing.expectEqual(@as(i64, 0), @as(i64, result.paths[1].stack_depth_at_end));
}

// F-0481 (CL-BUG-459): everything after a top-level OP_RETURN is data, never
// executed, but OP_IF/OP_ENDIF and OP_CHECKSIG were looked for in it.
// Proves: control flow and signature opcodes there do not count, and an
// OP_RETURN inside an OP_IF does not end the script.
test "bytes after a top-level OP_RETURN are data" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const parser = @import("analyzer_script_parser.zig");
    const Case = struct { hex: []const u8, paths: usize, sig: bool };
    for ([_]Case{
        .{ .hex = "51ac6a63", .paths = 1, .sig = true },
        .{ .hex = "6a68", .paths = 1, .sig = false },
        .{ .hex = "6a67", .paths = 1, .sig = false },
        .{ .hex = "51635168ac6a6363", .paths = 2, .sig = true },
        .{ .hex = "516a635168", .paths = 1, .sig = false },
        .{ .hex = "516aac", .paths = 1, .sig = false },
        .{ .hex = "636a63", .paths = 0, .sig = false }, // unbalanced
        .{ .hex = "636a68ac", .paths = 2, .sig = true },
    }) |c| {
        const result = try analyzePaths(a, try parser.parseScript(a, c.hex));
        try std.testing.expectEqual(c.paths, result.paths.len);
        if (c.paths > 0) try std.testing.expectEqual(c.sig, result.paths[0].has_check_sig);
    }
    const unreachable_op = try analyzePaths(a, try parser.parseScript(a, "516aac"));
    try std.testing.expectEqual(types.Code.UNREACHABLE_AFTER_RETURN, unreachable_op.findings[0].code);
}
