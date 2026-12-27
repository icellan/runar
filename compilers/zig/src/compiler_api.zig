const std = @import("std");
const types = @import("ir/types.zig");
const parse_zig = @import("passes/parse_zig.zig");
const parse_ts = @import("passes/parse_ts.zig");
const parse_sol = @import("passes/parse_sol.zig");
const parse_move = @import("passes/parse_move.zig");
const parse_go = @import("passes/parse_go.zig");
const parse_rust = @import("passes/parse_rust.zig");
const parse_python = @import("passes/parse_python.zig");
const parse_ruby = @import("passes/parse_ruby.zig");
const parse_java = @import("passes/parse_java.zig");
const validate_pass = @import("passes/validate.zig");
const typecheck_pass = @import("passes/typecheck.zig");
const expand_fixed_arrays = @import("passes/expand_fixed_arrays.zig");
const continuation_binding = @import("passes/continuation_binding.zig");
const ref_scope = @import("ir/ref_scope.zig");
const stateful_scaffold = @import("ir/stateful_scaffold.zig");
const required_fields = @import("ir/required_fields.zig");
const ir_json = @import("ir/json.zig");
const anf_lower = @import("passes/anf_lower.zig");
const constant_fold = @import("passes/constant_fold.zig");
const ec_optimizer = @import("passes/ec_optimizer.zig");
const stack_lower = @import("passes/stack_lower.zig");
const peephole = @import("passes/peephole.zig");
const emit = @import("codegen/emit.zig");
const input_limits = @import("frontend/input_limits.zig");
const lex_diag = @import("passes/lex_diag.zig");
const bindingvariant_directive = @import("frontend/bindingvariant_directive.zig");
const embed_always_warn = @import("passes/embed_always_warn.zig");

pub const SourceSizeExceededError = input_limits.SourceSizeError;
pub const MAX_SOURCE_BYTES = input_limits.MAX_SOURCE_BYTES;

/// Pass 4's own error set is merged in rather than flattened: a lowering
/// refusal like `UnrepresentableBranchOutputs` names the offending construct,
/// and collapsing it to the anonymous `ANFLowerFailed` left callers with an
/// unactionable diagnostic. `ANFLowerFailed` remains for the pass-4.25 /
/// pass-4.5 optimizers, which carry no such distinctions.
pub const CompileError = anf_lower.LowerError || error{
    ParseFailed,
    ValidationFailed,
    TypeCheckFailed,
    OutOfMemory,
    ANFLowerFailed,
    StackLowerFailed,
    EmitFailed,
    // BUG-008 follow-up: typed DoS-bound rejection of oversized source.
    SourceSizeExceeded,
    // F-230 (CX-BUG-128): a file extension no surface parser claims. Distinct
    // from `ParseFailed` (which means a recognized surface's parser rejected
    // the bytes) because this means NO parser ran at all — the caller's
    // answer should not read as "this is invalid Rúnar", it should read as
    // "this file is not one of the nine surfaces". Matches `main.zig`'s own
    // `error.UnsupportedFormat` for the identical `.unknown` case, so the CLI
    // and the library report the same error for the same refusal.
    UnsupportedFormat,
};

pub const CompileResult = struct {
    script_hex: []const u8,
    artifact_json: ?[]const u8,

    /// F-231 (CX-BUG-129): the warning-severity diagnostics `runPipeline`
    /// collected along the way — validator warnings (e.g. the V26 "no mutable
    /// properties" notice) and the issue-#109 readonly-DCE warnings. The CLI
    /// prints these to stderr via `printDiagnostics`; before this field, a
    /// library caller of `compileSource`/`compileSourceWithOptions` had no way
    /// to recover them at all. Additive: existing callers that only read
    /// `script_hex` / `artifact_json` are unaffected. Empty, never null — the
    /// success path this struct is returned from never fails the compile, but
    /// it can still carry zero warnings.
    warnings: []const []const u8,

    pub fn deinit(self: CompileResult, allocator: std.mem.Allocator) void {
        allocator.free(self.script_hex);
        if (self.artifact_json) |json| allocator.free(json);
        for (self.warnings) |line| allocator.free(line);
        allocator.free(self.warnings);
    }
};

pub const FileFormat = enum { runar_zig, runar_ts, runar_sol, runar_move, runar_go, runar_rs, runar_py, runar_rb, runar_java, unknown };

/// F-230: comptime-known text for `parseSource`'s `.unknown` branch, used
/// when the per-call `allocPrint`/`dupe` of the file-name-carrying message
/// fails under memory pressure. See the `.unknown` arm below.
const UNSUPPORTED_FORMAT_FALLBACK = "unsupported file extension (expected .runar.ts, .runar.sol, .runar.move, .runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)";

/// GK-GAP-005 / GK-GAP-006: the nine `.runar.*` suffixes match ignoring ASCII
/// case, and no file name (`""`) means the TypeScript surface; anything else is
/// `.unknown`, which `parseSource` refuses. The CLI (`main.zig`) routes through
/// this same function, adding only its `.json` IR branch.
pub fn detectFormat(path: []const u8) FileFormat {
    if (path.len == 0) return .runar_ts;
    const eic = std.ascii.endsWithIgnoreCase;
    if (eic(path, ".runar.zig")) return .runar_zig;
    if (eic(path, ".runar.ts")) return .runar_ts;
    if (eic(path, ".runar.sol")) return .runar_sol;
    if (eic(path, ".runar.move")) return .runar_move;
    if (eic(path, ".runar.go")) return .runar_go;
    if (eic(path, ".runar.rs")) return .runar_rs;
    if (eic(path, ".runar.py")) return .runar_py;
    if (eic(path, ".runar.rb")) return .runar_rb;
    if (eic(path, ".runar.java")) return .runar_java;
    return .unknown;
}

/// The diagnostic every tier gives an unrecognised suffix (GK-GAP-005).
pub const UNSUPPORTED_EXTENSION_FMT = "unsupported file extension: {s} (expected .runar.ts, .runar.sol, .runar.move, .runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)";

/// Validate `contract` with the validator its surface calls for: the `.runar.zig`
/// surface relaxes the `super()` constructor requirement, every other surface
/// does not. Extracted from `runPipeline` in R-093 so the SDK's frontend check
/// selects the validator the same way the CLI does instead of hard-wiring one.
pub fn validateForFile(
    work: std.mem.Allocator,
    contract: types.ContractNode,
    file_name: []const u8,
) !validate_pass.ValidationResult {
    // The format also selects the F-0033 rules, which depend on how a surface
    // spells a call to a built-in.
    const format: []const u8 = switch (detectFormat(file_name)) {
        .runar_zig => "zig",
        .runar_ts => "ts",
        .runar_sol => "sol",
        .runar_move => "move",
        .runar_go => "go",
        .runar_rs => "rs",
        .runar_py => "py",
        .runar_rb => "rb",
        .runar_java => "java",
        .unknown => "",
    };
    return validate_pass.validateForFormat(work, contract, format);
}

/// The shared `@sighash` refusal (N-244) for a non-TS surface, as a static
/// one-element error list.
fn sighashGuardErrors(format: FileFormat) []const []const u8 {
    return switch (format) {
        .runar_sol => &.{comptime input_limits.sighashDirectiveError("Solidity")},
        .runar_move => &.{comptime input_limits.sighashDirectiveError("Move")},
        .runar_py => &.{comptime input_limits.sighashDirectiveError("Python")},
        .runar_go => &.{comptime input_limits.sighashDirectiveError("Go DSL")},
        .runar_rs => &.{comptime input_limits.sighashDirectiveError("Rust")},
        .runar_rb => &.{comptime input_limits.sighashDirectiveError("Ruby")},
        .runar_zig => &.{comptime input_limits.sighashDirectiveError("Zig")},
        .runar_java => &.{comptime input_limits.sighashDirectiveError("Java")},
        .runar_ts, .unknown => unreachable,
    };
}

/// The `@bindingVariant` refusal (ports #170) for a non-TS surface, as a
/// static one-element error list.
fn bindingVariantGuardErrors(format: FileFormat) []const []const u8 {
    return switch (format) {
        .runar_sol => &.{comptime bindingvariant_directive.unsupportedError("Solidity")},
        .runar_move => &.{comptime bindingvariant_directive.unsupportedError("Move")},
        .runar_py => &.{comptime bindingvariant_directive.unsupportedError("Python")},
        .runar_go => &.{comptime bindingvariant_directive.unsupportedError("Go DSL")},
        .runar_rs => &.{comptime bindingvariant_directive.unsupportedError("Rust")},
        .runar_rb => &.{comptime bindingvariant_directive.unsupportedError("Ruby")},
        .runar_zig => &.{comptime bindingvariant_directive.unsupportedError("Zig")},
        .runar_java => &.{comptime bindingvariant_directive.unsupportedError("Java")},
        .runar_ts, .unknown => unreachable,
    };
}

/// The shared `@embedAlways` refusal (N-268, mirroring N-244) for a non-TS
/// surface, as a static one-element error list.
fn embedAlwaysGuardErrors(format: FileFormat) []const []const u8 {
    return switch (format) {
        .runar_sol => &.{comptime input_limits.embedAlwaysDirectiveError("Solidity")},
        .runar_move => &.{comptime input_limits.embedAlwaysDirectiveError("Move")},
        .runar_py => &.{comptime input_limits.embedAlwaysDirectiveError("Python")},
        .runar_go => &.{comptime input_limits.embedAlwaysDirectiveError("Go DSL")},
        .runar_rs => &.{comptime input_limits.embedAlwaysDirectiveError("Rust")},
        .runar_rb => &.{comptime input_limits.embedAlwaysDirectiveError("Ruby")},
        .runar_zig => &.{comptime input_limits.embedAlwaysDirectiveError("Zig")},
        .runar_java => &.{comptime input_limits.embedAlwaysDirectiveError("Java")},
        .runar_ts, .unknown => unreachable,
    };
}

/// Parse `source` by the format its `file_name` extension names, behind the
/// two guards that apply to EVERY frontend entry: the size guard immediately
/// below (N-136 — previously only `runPipeline`'s pass 0 enforced this, so a
/// caller that reached `parseSource` directly, as `frontend_api.zig`
/// re-exports it for, skipped the cap entirely) and the fail-closed directive
/// guard below that.
///
/// `pub` since R-093: the Zig SDK's `compileCheckSource` called `parseZig`
/// directly and so ran neither guard, which made the SDK's "is this valid
/// Runar?" answer disagree with the compiler's on the same input. There is one
/// guarded parse entry now, and both callers use it.
pub fn parseSource(work: std.mem.Allocator, source: []const u8, file_name: []const u8) ParsedSource {
    const parsed = parseSourceDispatch(work, source, file_name);
    const contract = parsed.contract orelse return parsed;
    if (parsed.errors.len != 0) return parsed;
    // F-0284: later passes tell the constructor from a method by this name.
    for (contract.methods) |m| {
        if (!std.mem.eql(u8, m.name, "constructor")) continue;
        const loc = m.source_loc orelse types.SourceLocation{ .file = file_name, .line = 0, .column = 0 };
        const msg = std.fmt.allocPrint(work, "{s}:{d}:{d}: {s}", .{ file_name, loc.line, lex_diag.diagCol(loc.column), lex_diag.METHOD_NAMED_CONSTRUCTOR }) catch lex_diag.METHOD_NAMED_CONSTRUCTOR;
        const errs: []const []const u8 = work.dupe([]const u8, &.{msg}) catch &.{lex_diag.METHOD_NAMED_CONSTRUCTOR};
        return .{ .contract = parsed.contract, .errors = errs };
    }
    return parsed;
}

const ParsedSource = struct { contract: ?types.ContractNode, errors: []const []const u8 };

fn parseSourceDispatch(work: std.mem.Allocator, source: []const u8, file_name: []const u8) ParsedSource {
    // DoS-bound size guard, enforced here directly rather than relying on
    // every caller (e.g. runPipeline's Pass 0) to check first. N-136.
    if (input_limits.sourceSizeGuardErrors(work, source)) |errs| {
        return .{ .contract = null, .errors = errs };
    }

    const format = detectFormat(file_name);

    // F-230 (CX-BUG-128): an unrecognized extension is refused BEFORE the
    // directive guard below (and before any parser runs) — it is the more
    // fundamental refusal: no surface claims this file at all, so there is
    // nothing to apply a surface-specific directive rule to. This ordering
    // also matters for callers: `compile_check.zig`'s `compileCheckSource`
    // calls `parseSource` directly (not through `runPipeline`), so if this
    // check ran after the directive guard, a `foo.txt` carrying `@sighash`
    // would report a `@sighash` diagnostic from one entry point while
    // `runPipeline`'s own `.unknown` mapping (below) reported
    // `UnsupportedFormat` from another — the same shape of divergence this
    // item exists to close, just one guard later.
    if (format == .unknown) {
        const msg = std.fmt.allocPrint(work, UNSUPPORTED_EXTENSION_FMT, .{file_name}) catch UNSUPPORTED_FORMAT_FALLBACK;
        const errs: []const []const u8 = work.dupe([]const u8, &.{msg}) catch &.{UNSUPPORTED_FORMAT_FALLBACK};
        return .{ .contract = null, .errors = errs };
    }

    // X-0007: a lone CR is refused before any tokenizer sees it (see
    // `input_limits.lineBreakGuard`). Not on .runar.py (X-0006 reads it as a line
    // break) or .runar.go (N-439/N-440: discarded inside a raw literal).
    // X-0008: the separators VT, FF, NEL, U+2028 and U+2029 are refused on
    // every surface, .runar.py and .runar.go included (same scan, same
    // position rule; the lone-CR part stays off there).
    if (input_limits.lineBreakGuardErrors(work, source, format == .runar_py or format == .runar_go)) |errs| {
        return .{ .contract = null, .errors = errs };
    }

    // Fail-closed guard: the `@sighash` (#123) / `@embedAlways` (#109) COMMENT
    // directives are read only on the `.runar.ts` surface. The other eight
    // surfaces spell both directives natively (N-093) and their parsers ignore
    // comments, so they must reject a comment directive rather than silently
    // drop it and change signing / DCE semantics; the message names the
    // native spelling. `.runar.ts` is exempt — its parser honours the comments.
    if (format != .runar_ts) {
        // N-244: any occurrence of `@sighash`, glued or not (N-039's rule).
        if (std.mem.indexOf(u8, source, "@sighash") != null) {
            return .{ .contract = null, .errors = sighashGuardErrors(format) };
        }
        if (input_limits.containsDirectiveToken(source, "@embedAlways")) {
            return .{ .contract = null, .errors = embedAlwaysGuardErrors(format) };
        }
        // Ports #170: `@bindingVariant` has no native spelling on any non-TS
        // surface; every occurrence of the marker is refused.
        if (std.mem.indexOf(u8, source, bindingvariant_directive.MARKER) != null) {
            return .{ .contract = null, .errors = bindingVariantGuardErrors(format) };
        }
    }

    return switch (format) {
        .runar_zig => blk: {
            const r = parse_zig.parseZig(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_ts => blk: {
            const r = parse_ts.parseTs(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_sol => blk: {
            const r = parse_sol.parseSol(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_move => blk: {
            const r = parse_move.parseMove(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_go => blk: {
            const r = parse_go.parseGo(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_rs => blk: {
            const r = parse_rust.parseRust(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_py => blk: {
            const r = parse_python.parsePython(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_rb => blk: {
            const r = parse_ruby.parseRuby(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        .runar_java => blk: {
            const r = parse_java.parseJava(work, source, file_name);
            break :blk .{ .contract = r.contract, .errors = r.errors };
        },
        // F-230 (CX-BUG-128): `.unknown` is handled above, before the
        // directive guard, and always returns from this function. It used to
        // fall back to the Zig-format parser here instead, so a file like
        // `contract.txt` was silently compiled as `.runar.zig` source
        // through the library while the CLI's `compile` subcommand rejected
        // the identical bytes outright — the same input accepted by one
        // public entry point and refused by the other.
        .unknown => unreachable,
    };
}

/// F-0864 (CL-GAP-415, CX-GAP-338): the error diagnostics a FAILED compile
/// collected, handed back on the caller's allocator.
///
/// `compileSourceWithOptions` can only return an error NAME, and logs the pass
/// diagnostics at warning level; a library caller that suppresses logging lost
/// the message and its `file:line:col:` coordinates even though the pipeline
/// had collected them. Pass a `*CompileDiagnostics` to
/// `compileSourceWithDiagnostics` to receive them. Each line is the fully
/// formatted text the CLI prints, pass prefix included (for example
/// `"  type error: C.runar.ts:7:4: ..."`). Free with `deinit`.
pub const CompileDiagnostics = struct {
    errors: []const []const u8 = &.{},

    pub fn deinit(self: CompileDiagnostics, allocator: std.mem.Allocator) void {
        for (self.errors) |line| allocator.free(line);
        allocator.free(self.errors);
    }
};

fn dupeLines(allocator: std.mem.Allocator, lines: []const []const u8) error{OutOfMemory}![]const []const u8 {
    const out = try allocator.alloc([]const u8, lines.len);
    var copied: usize = 0;
    errdefer {
        for (out[0..copied]) |line| allocator.free(line);
        allocator.free(out);
    }
    for (lines, 0..) |line, i| {
        out[i] = try allocator.dupe(u8, line);
        copied = i + 1;
    }
    return out;
}

/// Where `runPipeline` stops.
///
/// The CLI needs the two early stops: `--parse-only` halts after validate and
/// `--emit-ir` after the ANF optimizers. Stopping early is not just a speed
/// question — running stack lowering under `--emit-ir` would let a
/// stack-lowering refusal fail a command that only asked for the IR.
pub const StopAfter = enum { validate, anf, full };

pub const PipelineOptions = struct {
    disable_constant_folding: bool = false,
    stop_after: StopAfter = .full,
};

/// Per-pass diagnostics, collected rather than printed.
///
/// `runPipeline` appends fully-formatted lines — pass prefix included — so the
/// CLI and the library report identical text and neither has to know which
/// pass produced what. Lines are allocated from the caller's work allocator
/// (the compile arena), so they live exactly as long as the compile does.
pub const Diagnostics = struct {
    errors: std.ArrayListUnmanaged([]const u8) = .empty,
    warnings: std.ArrayListUnmanaged([]const u8) = .empty,

    /// Best-effort: a diagnostic that cannot be recorded is dropped rather than
    /// masking the compile error it was describing.
    fn add(
        list: *std.ArrayListUnmanaged([]const u8),
        allocator: std.mem.Allocator,
        prefix: []const u8,
        message: []const u8,
    ) void {
        const line = std.fmt.allocPrint(allocator, "{s}{s}", .{ prefix, message }) catch return;
        list.append(allocator, line) catch {};
    }

    fn addError(self: *Diagnostics, allocator: std.mem.Allocator, prefix: []const u8, message: []const u8) void {
        add(&self.errors, allocator, prefix, message);
    }

    /// N-463: a type error prints `file:line:col: ` when the checker located
    /// it (at the offending expression, as the TS reference does).
    fn addTypeErrors(self: *Diagnostics, allocator: std.mem.Allocator, tc: typecheck_pass.TypeCheckResult) void {
        for (tc.errors, 0..) |message, i| {
            const loc: ?types.SourceLocation = if (tc.error_locations.len == tc.errors.len) tc.error_locations[i] else null;
            self.addLocatedError(allocator, "  type error: ", .{ .message = message, .location = loc });
        }
    }

    fn addWarning(self: *Diagnostics, allocator: std.mem.Allocator, message: []const u8) void {
        add(&self.warnings, allocator, "  warning: ", message);
    }

    /// Like `addError`, but renders a `file:line:col: ` prefix when the
    /// diagnostic carries a location — the shape the Go / Python / Ruby tiers
    /// print (N-109). Column is converted 1-based -> 0-based here, the same
    /// conversion `codegen/emit.zig` performs for source maps, so the printed
    /// coordinates match those tiers byte for byte.
    ///
    /// Additive: a diagnostic with no location prints exactly as before, which
    /// is every validation diagnostic that predates N-109.
    fn addLocatedError(
        self: *Diagnostics,
        allocator: std.mem.Allocator,
        prefix: []const u8,
        d: types.CompilerDiagnostic,
    ) void {
        const loc = d.location orelse {
            add(&self.errors, allocator, prefix, d.message);
            return;
        };
        const col = if (loc.column > 0) loc.column - 1 else 0;
        const located = std.fmt.allocPrint(
            allocator,
            "{s}:{d}:{d}: {s}",
            .{ loc.file, loc.line, col, d.message },
        ) catch return add(&self.errors, allocator, prefix, d.message);
        add(&self.errors, allocator, prefix, located);
    }
};

/// Everything a caller can want out of a compile. Fields past the requested
/// `stop_after` are null.
pub const Pipeline = struct {
    /// Post-expansion contract (pre-expansion when `stop_after == .validate`).
    contract: types.ContractNode,
    /// Pre-optimization Pass-4 ANF program (before Pass 4.25 constant folding & Pass 4.5 EC opt).
    pre_opt_program: ?types.ANFProgram = null,
    program: ?types.ANFProgram = null,
    stack_program: ?types.StackProgram = null,
};

/// THE compile pipeline. Both entry points — `compileSourceWithOptions` and
/// the CLI's `compileFromSource` — run this and nothing else, so there is one
/// pass sequence rather than two kept in step by hand.
///
/// They were previously two hand-maintained copies, and they had drifted: the
/// library ran no `expand_fixed_arrays` pass at all, so a `FixedArray<T, N>`
/// property reached stack lowering unexpanded (R-027). Because the library is
/// what the Zig tier's unit tests call, those tests were validating a pipeline
/// that was not the one shipped in the binary.
///
/// `work` must be the caller's compile arena: every value in the returned
/// `Pipeline`, and every line in `diag`, is allocated from it.
pub fn runPipeline(
    work: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
    opts: PipelineOptions,
    diag: *Diagnostics,
) CompileError!Pipeline {
    // Pass 0: DoS-bound size guard. Reject oversized source BEFORE any
    // tokenizer / arena allocator touches the input. BUG-008 follow-up.
    input_limits.assertSourceBytesUnderLimit(source) catch return error.SourceSizeExceeded;

    // Pass 1: Parse (auto-detect format from file extension). `parseSource`
    // also carries the fail-closed `@sighash` / `@embedAlways` directive guard.
    const parse_result = parseSource(work, source, file_name);
    for (parse_result.errors) |message| diag.addError(work, "  parse error: ", message);
    // F-230: an unrecognized extension is a distinct refusal class from a
    // recognized surface's parser rejecting the bytes — `UnsupportedFormat`,
    // matching the CLI's `error.UnsupportedFormat` for the same `.unknown`
    // case, rather than `ParseFailed` (which would tell a caller the source
    // itself was invalid Rúnar, which was never evaluated).
    if (detectFormat(file_name) == .unknown) return error.UnsupportedFormat;
    if (parse_result.errors.len > 0) return error.ParseFailed;
    const contract = parse_result.contract orelse return error.ParseFailed;

    // Pass 2: Validate (Zig mode for .runar.zig — relaxes super() constructor requirement)
    const val_result = validateForFile(work, contract, file_name) catch return error.ValidationFailed;
    // N-422: the reference raises the loop-START refusal from ANF lowering, i.e.
    // AFTER type checking, so a program that is both (`let acc = seed; while
    // (acc < 5) {..}; assert_eq!(acc, ..)`: the loop variable is out of scope
    // after the loop) reports the type error, not the loop-start sentence. This
    // tier raises it from validation (its parsers drop the start expression),
    // so when that is the ONLY validation complaint let the type checker speak
    // first. Acceptance is unchanged: the program is refused either way.
    // `--parse-only` stops at validation, as before.
    if (val_result.errors.len > 0 and opts.stop_after != .validate) {
        var only_loop_start = true;
        for (val_result.errors) |d| {
            if (!std.mem.eql(u8, d.message, validate_pass.loop_start_diagnostic)) only_loop_start = false;
        }
        if (only_loop_start) {
            const early_tc = typecheck_pass.typeCheck(work, contract) catch return error.TypeCheckFailed;
            if (early_tc.errors.len > 0) {
                diag.addTypeErrors(work, early_tc);
                return error.TypeCheckFailed;
            }
        }
    }
    for (val_result.errors) |d| diag.addLocatedError(work, "  validation error: ", d);
    if (val_result.errors.len > 0) return error.ValidationFailed;
    for (val_result.warnings) |d| diag.addWarning(work, d.message);

    if (opts.stop_after == .validate) return .{ .contract = contract };

    // Pass 3: Typecheck
    const tc_result = typecheck_pass.typeCheck(work, contract) catch return error.TypeCheckFailed;
    diag.addTypeErrors(work, tc_result);
    if (tc_result.errors.len > 0) return error.TypeCheckFailed;

    // Pass 3b: Expand FixedArray properties into scalar siblings + dispatch
    // chains. No-op when the contract has no FixedArray properties.
    // D25: a 'bind' contract gains its hidden spent-outpoint state field here
    // (after typecheck, so user-facing arity rules never see it).
    const bound = continuation_binding.inject(work, contract) catch return error.OutOfMemory;
    const expanded = expand_fixed_arrays.expand(work, bound) catch return error.OutOfMemory;
    for (expanded.errors) |d| diag.addError(work, "  fixed-array error: ", d.message);
    if (expanded.errors.len > 0) return error.ValidationFailed;
    const expanded_contract = expanded.contract;

    // Pass 4: ANF Lower
    var lower_diag: anf_lower.LowerDiagnostic = .{};
    var program = anf_lower.lowerToANFWithDiagnostic(work, expanded_contract, &lower_diag) catch |err| {
        if (lower_diag.message) |message| diag.addError(work, "  anf lowering error: ", message);
        return err;
    };

    // N-071 on the source path too (Go's F-004 checks both paths). The
    // validator exempts StatefulSmartContract because the injected
    // continuation assert ends a state-writing method, but a TERMINAL stateful
    // method (no state write) gets no continuation: a body ending in a loop,
    // an else-less `if` or a binding reached stack lowering, which appended
    // OP_1 over the leftover state field (two items: CLEANSTACK failure on
    // every honest spend). Checked before folding, as Go does.
    for (program.methods) |m| {
        if (m.is_public and !std.mem.eql(u8, m.name, "constructor") and !ir_json.endsWithTerminalAssert(stack_lower.methodBindings(m))) {
            const msg = std.fmt.allocPrint(
                work,
                "IR validation: public method '{s}' must end with an assert() call (or an if/else whose arms both do, or a terminal raw_script with out_arity 1); otherwise the value its last binding leaves on the stack decides the spend",
                .{m.name},
            ) catch return error.OutOfMemory;
            diag.addError(work, "  anf lowering error: ", msg);
            return error.ANFLowerFailed;
        }
    }

    // D25 (fail closed): the lowered program must carry the continuation
    // binding the --ir loader demands. The classifier runs on the AST before
    // FixedArray expansion; a shape it misjudged would otherwise ship an
    // unbound (twin-input-stealable) continuation, so refuse instead.
    if (expanded_contract.parent_class == .stateful_smart_contract) {
        stateful_scaffold.checkContinuationBinding(work, program.properties, program.methods) catch |err| switch (err) {
            error.ContinuationUnbound => {
                diag.addError(work, "  anf lowering error: ", required_fields.lastDiagnostic() orelse "continuation not bound to its input");
                return error.ANFLowerFailed;
            },
            error.OutOfMemory => return error.OutOfMemory,
        };
    }
    // F-0164 (fail closed): the lowered program must also pass the --ir
    // loader's def-before-use / unique-property rule (ir/ref_scope.zig).
    ref_scope.check(work, program.properties, program.methods) catch |err| switch (err) {
        error.RefScopeViolation => {
            diag.addError(work, "  anf lowering error: ", required_fields.lastDiagnostic() orelse "operand names no earlier binding");
            return error.ANFLowerFailed;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    ref_scope.checkLocals(work, program.properties, program.methods) catch |err| switch (err) {
        error.RefScopeViolation => {
            diag.addError(work, "  anf lowering error: ", required_fields.lastDiagnostic() orelse "binding has the name of a property");
            return error.ANFLowerFailed;
        },
        error.OutOfMemory => return error.OutOfMemory,
    };

    // Wave 66: snapshot the pre-optimization Pass-4 ANF program before Pass 4.25
    // constant folding and Pass 4.5 EC optimization so `--verify-lean` passes true
    // pre-optimization ANF to Lean's `runarVerify`.
    const pre_opt_program = program;

    // Pass 4.25: Constant Fold
    if (!opts.disable_constant_folding) {
        program = constant_fold.foldConstantsAndPrune(work, program) catch |err| {
            diag.addError(work, "  constant folding error: ", @errorName(err));
            return error.ANFLowerFailed;
        };
    }

    // Pass 4.5: EC Optimize (always-on, matches TS compiler behavior)
    // Note: The EC optimizer has its own internal dead binding elimination
    // that runs only when EC optimizations produce dead code. A standalone
    // DCE pass must NOT run here because it incorrectly removes bindings
    // from private method bodies (whose last binding is the return value,
    // only referenced at inlining call sites in other methods).
    program = ec_optimizer.optimize(work, program) catch |err| {
        diag.addError(work, "  ec optimizer error: ", @errorName(err));
        return error.ANFLowerFailed;
    };

    // Issue #109: warn when DCE strips an un-annotated readonly field. Computed
    // from the post-optimizer ANF (the surviving load_prop set), mirroring the
    // TS reference's collectReferencedProps(optimizedAnf) placement.
    {
        const dce_warnings = embed_always_warn.collectDceWarnings(work, expanded_contract, &program) catch return error.OutOfMemory;
        for (dce_warnings) |d| diag.addWarning(work, d.message);
    }

    if (opts.stop_after == .anf) {
        return .{ .contract = expanded_contract, .pre_opt_program = pre_opt_program, .program = program };
    }

    // Pass 5: Stack Lower + Peephole
    // The mapped error set is deliberately coarse, so the underlying refusal
    // (`InvalidBuiltin`, `UnsupportedOperation`, …) is recorded as a diagnostic
    // rather than dropped — collapsing it to `StackLowerFailed` alone would
    // leave the caller with an unactionable message.
    const stack_program = stack_lower.lower(work, program) catch |err| {
        // F-0173: this refusal's sentence is recorded beside the error name.
        // F-0815: likewise the stack-depth refusal's sentence.
        const msg = if (err == error.MethodCallTarget)
            stack_lower.methodCallTargetDiag()
        else if (err == error.ReturnedArrayUsed)
            stack_lower.returnedArrayDiag()
        else if (err == error.MaxStackDepthExceeded)
            stack_lower.stackDepthDiag()
        else
            @errorName(err);
        diag.addError(work, "  stack lowering error: ", msg);
        return error.StackLowerFailed;
    };
    const optimized_methods = peephole.optimize(work, stack_program.methods) catch |err| {
        diag.addError(work, "  peephole error: ", @errorName(err));
        return error.StackLowerFailed;
    };

    return .{
        .contract = expanded_contract,
        .pre_opt_program = pre_opt_program,
        .program = program,
        .stack_program = .{
            .methods = optimized_methods,
            .contract_name = stack_program.contract_name,
            .properties = stack_program.properties,
            .constructor_params = stack_program.constructor_params,
        },
    };
}

/// Slice the `"script":"…"` value out of an emitted artifact JSON. The CLI's
/// `--hex` performs the same extraction, so the library and the binary hand
/// back the same bytes. The returned slice borrows from `artifact`.
pub fn extractArtifactScript(artifact: []const u8) error{MissingHex}![]const u8 {
    const marker = "\"script\":\"";
    const idx = std.mem.indexOf(u8, artifact, marker) orelse return error.MissingHex;
    const after = idx + marker.len;
    const end = std.mem.indexOfPos(u8, artifact, after, "\"") orelse return error.MissingHex;
    return artifact[after..end];
}

// Compile a source string through the full pipeline,
// returning both the hex script and the JSON artifact.
// Automatically detects the input format from the file_name extension.
pub fn compileSource(
    allocator: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
) CompileError!CompileResult {
    return compileSourceWithOptions(allocator, source, file_name, false);
}

/// As `compileSource`, but choosing the constant-folding mode.
///
/// The CLI (`main.zig`) has always been able to run either mode via
/// `--disable-constant-folding`; this API could only run fold-ON, so nothing
/// built on it could compare the two. Both modes matter: the 2026-08-06
/// dead-arm miscompile was fold-ON only, and the k=1 merge rejection it sits
/// beside was fold-OFF too — telling those apart needs both from one caller.
pub fn compileSourceWithOptions(
    allocator: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
    disable_constant_folding: bool,
) CompileError!CompileResult {
    return compileSourceWithDiagnostics(allocator, source, file_name, disable_constant_folding, null);
}

/// As `compileSourceWithOptions`, with an optional caller-owned diagnostics
/// out-parameter (F-0864). The typed `CompileError` is unchanged. When the
/// compile fails and `diagnostics_out` is non-null, the collected error lines
/// are copied onto `allocator` and stored in `diagnostics_out.*`; the caller
/// frees them with `CompileDiagnostics.deinit`. On success `diagnostics_out.*`
/// is left untouched. Copying is best-effort: running out of memory while
/// copying never masks the compile error being reported.
pub fn compileSourceWithDiagnostics(
    allocator: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
    disable_constant_folding: bool,
    diagnostics_out: ?*CompileDiagnostics,
) CompileError!CompileResult {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const work = arena.allocator();

    var diag: Diagnostics = .{};
    // `work` is the arena this frame tears down on return, so the refusal
    // detail is logged here and, when the caller asked for it, copied onto the
    // caller's allocator.
    const pipeline = runPipeline(work, source, file_name, .{
        .disable_constant_folding = disable_constant_folding,
    }, &diag) catch |err| {
        for (diag.errors.items) |line| std.log.warn("{s}", .{line});
        if (diagnostics_out) |out| {
            if (dupeLines(allocator, diag.errors.items)) |lines| {
                out.* = .{ .errors = lines };
            } else |_| {}
        }
        return err;
    };

    // Pass 6: Emit full artifact JSON
    const artifact_json_work = emit.emitArtifact(work, pipeline.stack_program.?, pipeline.program.?) catch return error.EmitFailed;

    // `script_hex` is the artifact's `script` field — the full dispatch-table
    // locking script, i.e. exactly what the CLI's `--hex` prints. It used to be
    // a newline-joined concatenation of per-method fragments, which is not a
    // valid locking script for a multi-method contract; `main.zig`'s
    // `compileFromIR` already carries that note, and the library never got it.
    const script_hex_work = extractArtifactScript(artifact_json_work) catch return error.EmitFailed;

    // Copy results to caller's allocator
    const script_hex = allocator.dupe(u8, script_hex_work) catch return error.OutOfMemory;
    errdefer allocator.free(script_hex);
    const artifact_json = allocator.dupe(u8, artifact_json_work) catch return error.OutOfMemory;
    errdefer allocator.free(artifact_json);

    // F-231: hand the collected warnings back on the caller's allocator too —
    // `diag.warnings.items` lives in the compile arena this function tears
    // down on return, so each line (and the backing slice) must be copied,
    // the same way `script_hex` and `artifact_json` already are.
    const warnings = allocator.alloc([]const u8, diag.warnings.items.len) catch return error.OutOfMemory;
    var copied: usize = 0;
    errdefer {
        for (warnings[0..copied]) |line| allocator.free(line);
        allocator.free(warnings);
    }
    for (diag.warnings.items, 0..) |line, i| {
        warnings[i] = allocator.dupe(u8, line) catch return error.OutOfMemory;
        copied = i + 1;
    }

    return .{
        .script_hex = script_hex,
        .artifact_json = artifact_json,
        .warnings = warnings,
    };
}

// Compile a .runar.zig source string to hex Bitcoin Script only.
pub fn compileSourceToHex(
    allocator: std.mem.Allocator,
    source: []const u8,
    file_name: []const u8,
) CompileError![]const u8 {
    const result = try compileSource(allocator, source, file_name);
    if (result.artifact_json) |json| allocator.free(json);
    for (result.warnings) |line| allocator.free(line);
    allocator.free(result.warnings);
    return result.script_hex;
}

/// Check that a hex string contains a given opcode hex byte at a byte-aligned boundary.
/// Steps by 2 chars (1 byte) to avoid matching bytes that are part of push data values.
fn hexContainsOpcode(hex: []const u8, opcode: []const u8) bool {
    std.debug.assert(opcode.len == 2);
    if (hex.len < 2) return false;
    var i: usize = 0;
    while (i + 1 < hex.len) : (i += 2) {
        if (hex[i] == opcode[0] and hex[i + 1] == opcode[1]) return true;
    }
    return false;
}

test "compile P2PKH contract to hex" {
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const P2PKH = struct {
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pubKeyHash: runar.Addr,
        \\
        \\    pub fn init(pubKeyHash: runar.Addr) P2PKH {
        \\        return .{ .pubKeyHash = pubKeyHash };
        \\    }
        \\
        \\    pub fn unlock(self: *const P2PKH, sig: runar.Sig, pubKey: runar.PubKey) void {
        \\        runar.assert(runar.hash160(pubKey) == self.pubKeyHash);
        \\        runar.assert(runar.checkSig(sig, pubKey));
        \\    }
        \\};
    ;

    const hex = try compileSourceToHex(std.testing.allocator, source, "P2PKH.runar.zig");
    defer std.testing.allocator.free(hex);

    // Should produce non-empty hex
    try std.testing.expect(hex.len > 0);

    // P2PKH script should contain OP_DUP (76), OP_HASH160 (a9),
    // OP_EQUALVERIFY (88), OP_CHECKSIG (ac) — use byte-aligned checks to
    // avoid spurious matches inside push data values.
    try std.testing.expect(hexContainsOpcode(hex, "76")); // OP_DUP
    try std.testing.expect(hexContainsOpcode(hex, "a9")); // OP_HASH160
    try std.testing.expect(hexContainsOpcode(hex, "ac")); // OP_CHECKSIG
}

test "artifact contains source map entries" {
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const P2PKH = struct {
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pubKeyHash: runar.Addr,
        \\
        \\    pub fn init(pubKeyHash: runar.Addr) P2PKH {
        \\        return .{ .pubKeyHash = pubKeyHash };
        \\    }
        \\
        \\    pub fn unlock(self: *const P2PKH, sig: runar.Sig, pubKey: runar.PubKey) void {
        \\        runar.assert(runar.hash160(pubKey) == self.pubKeyHash);
        \\        runar.assert(runar.checkSig(sig, pubKey));
        \\    }
        \\};
    ;

    const result = try compileSource(std.testing.allocator, source, "P2PKH.runar.zig");
    defer result.deinit(std.testing.allocator);

    // Artifact JSON should contain sourceMap
    try std.testing.expect(result.artifact_json != null);
    const json = result.artifact_json.?;
    // GAP-002: sourceMap is now wrapped in {"mappings":[...]} per the
    // canonical schema. The substring check shifts accordingly.
    try std.testing.expect(std.mem.indexOf(u8, json, "\"sourceMap\":{\"mappings\":[") != null);
    // sourceMap should reference the source file
    try std.testing.expect(std.mem.indexOf(u8, json, "P2PKH.runar.zig") != null);
}

test "compile returns error for invalid contract" {
    // Expected refusal: keep its diagnostic off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    const source = "this is not valid zig";
    try std.testing.expectError(
        error.ParseFailed,
        compileSourceToHex(std.testing.allocator, source, "bad.runar.zig"),
    );
}

// F-0864: with logging off, a failed compile's located message still reaches
// the caller through the diagnostics out-parameter, and the typed error is the
// one the plain entry point returns.
test "compileSourceWithDiagnostics hands the type error line back to the caller" {
    // Expected refusal: keep its warning-level log off stderr (see build.zig).
    std.testing.log_level = .err;
    defer std.testing.log_level = .warn;
    const source =
        \\class C extends SmartContract {
        \\  readonly pk: PubKey;
        \\  constructor(pk: PubKey) { super(pk); this.pk = pk; }
        \\  private h(s: Sig): void { assert(checkSig(s, this.pk)); }
        \\  public m(sig: Sig) {
        \\    this.h(sig);
        \\    this.h(sig);
        \\    assert(true);
        \\  }
        \\}
    ;
    var diagnostics: CompileDiagnostics = .{};
    defer diagnostics.deinit(std.testing.allocator);
    try std.testing.expectError(
        error.TypeCheckFailed,
        compileSourceWithDiagnostics(std.testing.allocator, source, "Affine.runar.ts", false, &diagnostics),
    );
    var found = false;
    for (diagnostics.errors) |line| {
        if (std.mem.indexOf(u8, line, "type error: ") != null and
            std.mem.indexOf(u8, line, "affine value 'sig' has already been consumed") != null) found = true;
    }
    try std.testing.expect(found);

    // The plain entry point reports the same typed error and needs no out-parameter.
    try std.testing.expectError(
        error.TypeCheckFailed,
        compileSourceWithOptions(std.testing.allocator, source, "Affine.runar.ts", false),
    );
}

test "compileSourceWithDiagnostics leaves the out-parameter empty on success" {
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const P2PKH = struct {
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pubKeyHash: runar.Addr,
        \\
        \\    pub fn init(pubKeyHash: runar.Addr) P2PKH {
        \\        return .{ .pubKeyHash = pubKeyHash };
        \\    }
        \\
        \\    pub fn unlock(self: *const P2PKH, sig: runar.Sig, pubKey: runar.PubKey) void {
        \\        runar.assert(runar.hash160(pubKey) == self.pubKeyHash);
        \\        runar.assert(runar.checkSig(sig, pubKey));
        \\    }
        \\};
    ;
    var diagnostics: CompileDiagnostics = .{};
    defer diagnostics.deinit(std.testing.allocator);
    const result = try compileSourceWithDiagnostics(std.testing.allocator, source, "P2PKH.runar.zig", false, &diagnostics);
    defer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), diagnostics.errors.len);
}

test "addDataOutput produces add_data_output ANF node" {
    // Stateful contract that declares a data output alongside a state
    // continuation. The ANF output must include both an add_data_output
    // node (tracked separately) and the continuation-hash machinery wiring
    // the data output between state outputs and the change output.
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const DataCounter = struct {
        \\    pub const Contract = runar.StatefulSmartContract;
        \\
        \\    count: i64 = 0,
        \\
        \\    pub fn init(count: i64) DataCounter {
        \\        return .{ .count = count };
        \\    }
        \\
        \\    pub fn tick(self: *DataCounter, data: runar.ByteString) void {
        \\        self.count = self.count + 1;
        \\        self.addDataOutput(0, data);
        \\    }
        \\};
    ;

    const result = try compileSource(std.testing.allocator, source, "DataCounter.runar.zig");
    defer result.deinit(std.testing.allocator);

    const json = result.artifact_json orelse return error.TestExpectedJson;
    try std.testing.expect(std.mem.indexOf(u8, json, "add_data_output") != null);
    // The hex script should be non-empty and include the state-output
    // continuation path (bsvz OP_HASH256 followed by OP_EQUALVERIFY-ish
    // structure). Presence of any non-empty script is enough here.
    try std.testing.expect(result.script_hex.len > 0);
}

test "addDataOutput emits the raw-output wire-shape opcodes in compiled hex" {
    // GAP-m3: a dedicated codegen op-shape pin for the addDataOutput
    // intrinsic. The conformance suite gates cross-tier byte parity, but
    // this test catches a wrong-opcode regression in the Zig stack lowerer
    // locally. add_data_output lowers to the same wire shape as
    // add_raw_output: OP_SIZE + varint + OP_CAT + 8-byte LE amount via
    // OP_NUM2BIN + OP_CAT (mirrors Go's TestStack_AddDataOutput_WireShape).
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const DataLogger = struct {
        \\    pub const Contract = runar.StatefulSmartContract;
        \\
        \\    count: i64 = 0,
        \\
        \\    pub fn init(count: i64) DataLogger {
        \\        return .{ .count = count };
        \\    }
        \\
        \\    pub fn log(self: *DataLogger, note: runar.ByteString) void {
        \\        self.count = self.count + 1;
        \\        self.addDataOutput(0, note);
        \\    }
        \\};
    ;

    const hex = try compileSourceToHex(std.testing.allocator, source, "DataLogger.runar.zig");
    defer std.testing.allocator.free(hex);

    // The data-output serialization building blocks must be present:
    //   OP_SIZE (0x82), OP_CAT (0x7e), OP_NUM2BIN (0x80).
    try std.testing.expect(hexContainsOpcode(hex, "82")); // OP_SIZE — script-len prefix
    try std.testing.expect(hexContainsOpcode(hex, "7e")); // OP_CAT — output assembly
    try std.testing.expect(hexContainsOpcode(hex, "80")); // OP_NUM2BIN — 8-byte LE satoshis
}

test "addDataOutput without state mutation still emits continuation hash" {
    // A stateful method that does NOT mutate state but declares a data
    // output must still trigger the continuation-hash machinery
    // (needs_change_output = true, needs_new_amount = true).
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const DataOnly = struct {
        \\    pub const Contract = runar.StatefulSmartContract;
        \\
        \\    owner: runar.Addr,
        \\
        \\    pub fn init(owner: runar.Addr) DataOnly {
        \\        return .{ .owner = owner };
        \\    }
        \\
        \\    pub fn emit(self: *DataOnly, data: runar.ByteString) void {
        \\        _ = self;
        \\        self.addDataOutput(0, data);
        \\    }
        \\};
    ;

    const result = try compileSource(std.testing.allocator, source, "DataOnly.runar.zig");
    defer result.deinit(std.testing.allocator);

    const json = result.artifact_json orelse return error.TestExpectedJson;
    try std.testing.expect(std.mem.indexOf(u8, json, "add_data_output") != null);
    // Change-output / newAmount implicit params must appear in the ABI.
    try std.testing.expect(std.mem.indexOf(u8, json, "_changePKH") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "_changeAmount") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "_newAmount") != null);
}

// ---------------------------------------------------------------------------
// Rabin signature codegen — end-to-end source -> hex pin
// ---------------------------------------------------------------------------
//
// GAP-040 (audits/cross-language-completeness-20260510.md, Section 4 / F14):
// The Zig Rabin emitter (`compilers/zig/src/passes/helpers/crypto_emitters.zig
// :appendVerifyRabinSig`) had only a low-level instruction-list unit test
// (line 191: "implemented crypto emitters append instructions"); there was
// no test exercising the full source -> parse -> validate -> typecheck ->
// ANF -> stack-lower -> emit pipeline for `verifyRabinSig`. The conformance
// fixture `oracle-price` hits this path transitively, but a regression
// in Zig stack-lower's dispatch (`stack_lower.zig:1465`) or in the
// crypto-emitter dispatch (`stack_lower.zig:1580`) would only surface as a
// hex divergence in the cross-tier conformance step rather than as a
// targeted failure inside `zig build test`.
//
// The reference Rabin opcode sequence (mirrored across all 7 compilers):
//   OP_SWAP OP_ROT OP_DUP OP_MUL OP_ADD OP_SWAP OP_MOD OP_SWAP OP_SHA256
//   <push 0x00> OP_CAT OP_BIN2NUM OP_NUMEQUAL
// = bytes 7c 7b 76 95 93 7c 97 7c a8 87 (all single-byte opcodes).

test "verifyRabinSig end-to-end source compiles and emits Rabin opcode sequence" {
    // Minimal stateless contract that calls verifyRabinSig directly.
    // Mirrors the structure of `examples/zig/oracle-price/OraclePriceFeed.runar.zig`
    // but without the surrounding price + checkSig wiring so the assertions
    // below isolate the Rabin opcode pattern. Stateless to avoid the
    // checkPreimage continuation injection masking the Rabin tail.
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const RabinOnly = struct {
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pubKey: runar.RabinPubKey,
        \\
        \\    pub fn init(pubKey: runar.RabinPubKey) RabinOnly {
        \\        return .{ .pubKey = pubKey };
        \\    }
        \\
        \\    pub fn unlock(
        \\        self: *const RabinOnly,
        \\        msg: runar.ByteString,
        \\        sig: runar.RabinSig,
        \\        padding: runar.ByteString,
        \\    ) void {
        \\        runar.assert(runar.verifyRabinSig(msg, sig, padding, self.pubKey));
        \\    }
        \\};
    ;

    const hex = try compileSourceToHex(std.testing.allocator, source, "RabinOnly.runar.zig");
    defer std.testing.allocator.free(hex);

    // 1. Hex must be non-empty.
    try std.testing.expect(hex.len > 0);

    // 2. The Rabin verifier emits 10 single-byte opcodes. Each must appear
    //    at least once in the script. Use byte-aligned hex matching to avoid
    //    spurious matches inside push-data payloads.
    //    Reference (crypto_emitters.zig:67-78):
    //      OP_SWAP=7c OP_ROT=7b OP_DUP=76 OP_MUL=95 OP_ADD=93
    //      OP_SWAP=7c OP_MOD=97 OP_SWAP=7c OP_SHA256=a8
//      PUSH1(00)=0100 OP_CAT=7e OP_BIN2NUM=81 OP_NUMEQUAL=9c
    //    OP_SWAP and OP_ADD also appear naturally elsewhere in stateless-contract
    //    boilerplate; we therefore pin only the Rabin-specific pair (OP_MUL,
    //    OP_MOD) plus the closing OP_SHA256/OP_EQUAL to disambiguate.
    try std.testing.expect(hexContainsOpcode(hex, "95")); // OP_MUL — Rabin sig^2
    try std.testing.expect(hexContainsOpcode(hex, "97")); // OP_MOD — sig^2 mod n
    try std.testing.expect(hexContainsOpcode(hex, "a8")); // OP_SHA256 — hash(msg)
    // BUG-011: the final compare is NUMERIC (OP_NUMEQUAL=9c), not the byte
    // compare (OP_EQUAL=87) it used to be — a byte compare refused ~50% of
    // honest signatures because OP_MOD's minimal Script number carries a sign
    // byte the raw 32-byte digest does not.
    try std.testing.expect(hexContainsOpcode(hex, "9c")); // OP_NUMEQUAL — final check
}

test "verifyRabinSig hex contains contiguous Rabin opcode subsequence" {
    // Stronger pin: assert the EXACT Rabin opcode subsequence appears
    // contiguously in the emitted hex. The expected substring is the
    // byte concatenation of (post BUG-010 + BUG-011 + F-047, 20 opcodes):
    //   SWAP=7c DUP=76 OP_0=00 PUSH3(65536)=03000001 WITHIN=a5 VERIFY=69
    //   ROT=7b DUP=76 MUL=95 ADD=93 OVER=78 MOD=97 ROT=7b SHA256=a8
    //   PUSH1(00)=0100 CAT=7e BIN2NUM=81 ROT=7b MOD=97 NUMEQUAL=9c
    // The leading 5-opcode prefix (DUP OP_0 PUSH3 65536 WITHIN VERIFY) is
    // the BUG-010 padding range check (0 <= padding < 65536).
    const source =
        \\const runar = @import("runar");
        \\
        \\pub const RabinOnly = struct {
        \\    pub const Contract = runar.SmartContract;
        \\
        \\    pubKey: runar.RabinPubKey,
        \\
        \\    pub fn init(pubKey: runar.RabinPubKey) RabinOnly {
        \\        return .{ .pubKey = pubKey };
        \\    }
        \\
        \\    pub fn unlock(
        \\        self: *const RabinOnly,
        \\        msg: runar.ByteString,
        \\        sig: runar.RabinSig,
        \\        padding: runar.ByteString,
        \\    ) void {
        \\        runar.assert(runar.verifyRabinSig(msg, sig, padding, self.pubKey));
        \\    }
        \\};
    ;

    const hex = try compileSourceToHex(std.testing.allocator, source, "RabinOnly.runar.zig");
    defer std.testing.allocator.free(hex);

    // Contiguous Rabin opcode subsequence (34 ops post-F-368; the PUSH 65536
    // contributes 1 length byte + 3 data bytes = 4 hex octets in the middle).
    // Bytes:
    //   7c          OP_SWAP
    //   76 00       OP_DUP OP_0           (BUG-010 range check)
    //   03 00 00 01 PUSH 65536 (LE)
    //   a5 69       OP_WITHIN OP_VERIFY
    //   7b          OP_ROT
    //   76 95 93 7c 97 7c a8 87           original tail
    // BUG-011 tail: OP_SHA256=a8 PUSH1(00)=0100 OP_CAT=7e OP_BIN2NUM=81
    // then F-047's digest reduction OP_ROT=7b OP_MOD=97, then OP_NUMEQUAL=9c.
    // F-144 operand-sign normalization PUSH1(00)=0100 OP_CAT=7e OP_BIN2NUM=81
    // before OP_SWAP (pubKey), after OP_SWAP (padding) and after the first
    // OP_ROT (sig). F-368's sig < pubKey gate OP_DUP=76 OP_3=53 OP_PICK=79
    // OP_LESSTHAN=9f OP_VERIFY=69 follows the sig normalization. Verified
    // against the compiler's actual output for THIS
    // contract, not inferred: although `unlock` wraps the call in runar.assert,
    // the peephole does NOT fuse to OP_NUMEQUALVERIFY here (the oracle-price
    // fixture does fuse, so the fused form is context-dependent and must not be
    // assumed).
    const rabin_subseq = "01007e81" ++ "7c" ++ "01007e81" ++ "7600" ++ "03000001" ++ "a5697b" ++ "01007e81" ++ "7653799f69" ++ "769593" ++ "78977b" ++ "a8" ++ "0100" ++ "7e" ++ "81" ++ "7b97" ++ "9c";
    const found = std.mem.indexOf(u8, hex, rabin_subseq);
    if (found == null) {
        std.debug.print(
            "Rabin opcode subsequence {s} not found in script hex.\nFull hex:\n{s}\n",
            .{ rabin_subseq, hex },
        );
    }
    try std.testing.expect(found != null);
}

test "verifyRabinSig appendVerifyRabinSig emits exactly 34 opcodes" {
    // Direct emitter pin: the appendVerifyRabinSig builder helper must
    // emit exactly 34 instructions (matching the cross-tier reference,
    // post BUG-010 + BUG-011 + F-047 + F-144 + F-368: 10 original + 5 padding-range-check
    // ops + 4 digest-encoding-normalization ops, minus the OP_EQUAL that
    // OP_NUMEQUAL replaced, + 2 digest-reduction ops + 3x3 operand-sign ops
    // + 5 sig < pubKey ops).
    const crypto_emitters = @import("passes/helpers/crypto_emitters.zig");
    const registry = @import("passes/helpers/crypto_builtins.zig");

    var list: std.ArrayListUnmanaged(crypto_emitters.CryptoInstruction) = .empty;
    defer list.deinit(std.testing.allocator);

    try crypto_emitters.appendBuiltinInstructions(&list, std.testing.allocator, registry.CryptoBuiltin.verify_rabin_sig);
    try std.testing.expectEqual(@as(usize, 34), list.items.len);

    // Pin the exact opcode order (the cross-compiler reference). Position 9
    // is a push of the BUG-010 padding limit (65536) — checked separately.
    const expected_opcodes = [_]?[]const u8{
        null, // index 0: push_data(0x00) — F-144 pubKey sign byte
        "OP_CAT",
        "OP_BIN2NUM",
        "OP_SWAP",
        null, // index 4: push_data(0x00) — F-144 padding sign byte
        "OP_CAT",
        "OP_BIN2NUM",
        "OP_DUP",
        "OP_0",
        null, // push_int(65536)
        "OP_WITHIN",
        "OP_VERIFY",
        "OP_ROT",
        null, // index 13: push_data(0x00) — F-144 sig sign byte
        "OP_CAT",
        "OP_BIN2NUM",
        "OP_DUP", // F-368: sig < pubKey
        null, // index 17: push_int(3) — F-368 pick depth
        "OP_PICK",
        "OP_LESSTHAN",
        "OP_VERIFY",
        "OP_DUP",
        "OP_MUL",
        "OP_ADD",
        "OP_OVER", // F-047: keep pubKey for the digest reduction
        "OP_MOD",
        "OP_ROT",
        "OP_SHA256",
        null, // index 28: push_data(0x00) — BUG-011 digest sign byte
        "OP_CAT",
        "OP_BIN2NUM",
        "OP_ROT", // F-047
        "OP_MOD", // F-047: SHA256(msg) mod pubKey
        "OP_NUMEQUAL",
    };
    for (expected_opcodes, 0..) |maybe_name, i| {
        if (maybe_name) |name| {
            switch (list.items[i]) {
                .op_name => |op| try std.testing.expectEqualStrings(name, op),
                else => return error.UnexpectedInstructionKind,
            }
        } else if (i == 9) {
            switch (list.items[i]) {
                .push_int => |v| try std.testing.expectEqual(@as(i64, 65536), v),
                else => return error.UnexpectedInstructionKind,
            }
        } else if (i == 17) {
            switch (list.items[i]) {
                .push_int => |v| try std.testing.expectEqual(@as(i64, 3), v),
                else => return error.UnexpectedInstructionKind,
            }
        } else {
            // F-144 operand sign bytes (0, 4, 13), BUG-011 digest sign byte (28).
            switch (list.items[i]) {
                .push_data => |b| try std.testing.expectEqualSlices(u8, &.{0x00}, b),
                else => return error.UnexpectedInstructionKind,
            }
        }
    }
}
