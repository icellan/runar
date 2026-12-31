//! Pass 2: Validate — checks a ContractNode against Runar language constraints.
//!
//! Takes the AST produced by Pass 1 (Parse) and reports errors/warnings WITHOUT
//! modifying it. Direct port of compilers/python/runar_compiler/frontend/validator.py.
//!
//! Checks performed:
//!   1. Valid property types (no void, positive array lengths, no custom types)
//!   2. SmartContract: all properties must be readonly
//!   3. StatefulSmartContract: warn if no mutable properties
//!   4. StatefulSmartContract: txPreimage must not be declared (implicit)
//!   5. Constructor must have super() call and assign all properties
//!   6. No recursion (build call graph, DFS cycle detection)
//!   7. Public methods must end with assert (stateless contracts)
//!   8. StatefulSmartContract: warn on manual checkPreimage/getStateScript

const std = @import("std");
const types = @import("../ir/types.zig");
const sighash_validate = @import("sighash_validate.zig");
const continuation_binding = @import("continuation_binding.zig");
const reserved_names = @import("reserved_names.zig");
const input_limits = @import("../frontend/input_limits.zig");
const continuation_rules = @import("continuation_rules.zig");
const typecheck = @import("typecheck.zig");
const multisig_repeated_key = @import("multisig_repeated_key.zig");
const loop_var_write = @import("loop_var_write.zig");
const constructor_writes = @import("constructor_writes.zig");
const builtin_arity = @import("../ir/builtin_arity.zig");

const Allocator = std.mem.Allocator;
const ContractNode = types.ContractNode;
const PropertyNode = types.PropertyNode;
const ConstructorNode = types.ConstructorNode;
const MethodNode = types.MethodNode;
const Expression = types.Expression;
const Statement = types.Statement;
const ForStmt = types.ForStmt;
const SourceLocation = types.SourceLocation;
const RunarType = types.RunarType;
const ParentClass = types.ParentClass;
const CompilerDiagnostic = types.CompilerDiagnostic;
const DiagnosticSeverity = types.DiagnosticSeverity;

// ============================================================================
// Public API
// ============================================================================

pub const ValidationResult = struct {
    errors: []CompilerDiagnostic,
    warnings: []CompilerDiagnostic,
};

const ConstructorValidationMode = enum {
    generic,
    zig,
};

/// Validate a Runar AST against language subset constraints.
/// Reports errors and warnings. The one AST write is D25's: the effective
/// `sighash_type` of a mutate-only contract's continuation methods
/// (continuation_binding.zig; idempotent).
/// Caller owns the returned slices and must free them with the same allocator.
pub fn validate(allocator: Allocator, contract: ContractNode) !ValidationResult {
    return validateWithMode(allocator, contract, .generic, "");
}

/// Validate a Zig AST against Runar language subset constraints.
/// Zig constructors use `init` field assignment, not `super(...)`.
pub fn validateZig(allocator: Allocator, contract: ContractNode) !ValidationResult {
    return validateWithMode(allocator, contract, .zig, "zig");
}

/// Validate an AST parsed from a `.runar.<format>` source (`format` is the
/// lower-case suffix: "ts", "py", "zig", ...). Same as `validate` /
/// `validateZig`, plus the rules that depend on the source format (F-0033).
pub fn validateForFormat(allocator: Allocator, contract: ContractNode, format: []const u8) !ValidationResult {
    const mode: ConstructorValidationMode = if (std.mem.eql(u8, format, "zig")) .zig else .generic;
    return validateWithMode(allocator, contract, mode, format);
}

fn validateWithMode(
    allocator: Allocator,
    contract: ContractNode,
    mode: ConstructorValidationMode,
    format: []const u8,
) !ValidationResult {
    var errors: std.ArrayListUnmanaged(CompilerDiagnostic) = .empty;
    defer errors.deinit(allocator);
    var warnings: std.ArrayListUnmanaged(CompilerDiagnostic) = .empty;
    defer warnings.deinit(allocator);

    try validateProperties(allocator, contract, &errors, &warnings);
    try validateConstructor(allocator, contract, mode, format, &errors);
    try validateMethods(allocator, contract, &errors, &warnings);
    try checkInjectedParamWrites(allocator, contract, &errors);
    try checkLocalWritesInConditionalArms(allocator, contract, &errors);
    const call_depth_exceeded = try checkNoRecursion(allocator, contract, &errors);
    try checkReservedNames(allocator, contract, &errors);
    try checkRedeclarations(allocator, contract, &errors);
    try checkDuplicateMethods(allocator, contract, &errors);
    try checkDuplicatePropertiesAndParams(allocator, contract, &errors);
    try checkBuiltinCapturedByPrivateMethod(allocator, contract, format, &errors);
    // N-180: the Rabin-provenance and sighash passes walk the private-method
    // call graph; past MAX_CALL_DEPTH that walk is the very depth the limit
    // refuses, so stop here.
    if (call_depth_exceeded) {
        return .{
            .errors = try errors.toOwnedSlice(allocator),
            .warnings = try warnings.toOwnedSlice(allocator),
        };
    }
    try checkRabinPubKeyProvenance(allocator, contract, &errors);

    // Issue #123: reject preimage-field reads / output bindings that are
    // unsound under a method's declared @sighash mode (security core). The pass
    // emits both errors (unsound usages) and warnings (e.g. an explicit
    // single-output SINGLE covenant whose same-index value cannot be pinned
    // statically), so route each diagnostic to the matching bucket.
    {
        var sighash_diags: std.ArrayListUnmanaged(CompilerDiagnostic) = .empty;
        defer sighash_diags.deinit(allocator);
        // D25: classify the contract's continuation binding and set the
        // effective sighash of a mutate-only contract's continuation methods
        // (SINGLE) BEFORE the field checks, so they and every later pass see
        // the effective mode. The one place this pass writes the AST
        // (method.sighash_type only; idempotent). See continuation_binding.zig.
        try continuation_binding.resolve(allocator, contract, &sighash_diags);
        try sighash_validate.validateSighashUsage(allocator, contract, &sighash_diags);
        for (sighash_diags.items) |d| {
            if (d.severity == .warning) {
                try warnings.append(allocator, d);
            } else {
                try errors.append(allocator, d);
            }
        }
    }

    // #199: a stateful contract none of whose public methods is terminal or
    // sizes its own outputs can never release its satoshis (advisory only;
    // see continuation_rules.zig).
    if (try continuation_rules.releaseTrapWarning(allocator, contract)) |w| {
        try warnings.append(allocator, w);
    }

    // F-0935: a key listed twice in one checkMultiSig list counts twice (advisory only).
    try multisig_repeated_key.warn(allocator, contract, &warnings);

    return .{
        .errors = try errors.toOwnedSlice(allocator),
        .warnings = try warnings.toOwnedSlice(allocator),
    };
}

/// N-065 / N-060: refuse a declared identifier spelled like a name a compiler
/// pass mints (see reserved_names.zig). Checks properties, method names,
/// constructor and method parameters, locals and loop variables. A stateful
/// `txPreimage` PROPERTY keeps its older, dedicated diagnostic (V27).
fn checkReservedNames(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const Checker = struct {
        a: Allocator,
        errs: *std.ArrayListUnmanaged(CompilerDiagnostic),
        stateful: bool,

        fn check(self: @This(), name: []const u8, loc: ?SourceLocation) !void {
            if (!reserved_names.isReservedSourceName(name, self.stateful)) return;
            const msg = try reserved_names.message(self.a, name);
            try self.errs.append(self.a, .{ .message = msg, .location = loc, .severity = .@"error", .owned_message = true });
        }

        fn walk(self: @This(), stmts: []const Statement, loc: ?SourceLocation) !void {
            for (stmts) |stmt| switch (stmt) {
                .const_decl => |d| try self.check(d.name, d.source_loc orelse loc),
                .let_decl => |d| try self.check(d.name, d.source_loc orelse loc),
                .if_stmt => |i| {
                    try self.walk(i.then_body, loc);
                    if (i.else_body) |e| try self.walk(e, loc);
                },
                .for_stmt => |f| {
                    try self.check(f.var_name, f.source_loc orelse loc);
                    try self.walk(f.body, loc);
                },
                else => {},
            };
        }
    };
    const c = Checker{ .a = allocator, .errs = errors, .stateful = contract.parent_class == .stateful_smart_contract };

    for (contract.properties) |prop| {
        if (c.stateful and std.mem.eql(u8, prop.name, "txPreimage")) continue;
        try c.check(prop.name, prop.source_loc);
    }
    for (contract.constructor.params) |p| try c.check(p.name, null);
    try c.walk(contract.constructor.body, null);
    for (contract.methods) |m| {
        if (!std.mem.eql(u8, m.name, "constructor")) try c.check(m.name, m.source_loc);
        for (m.params) |p| try c.check(p.name, m.source_loc);
        try c.walk(m.body, m.source_loc);
    }
}

/// GK-BUG-015: a contract cannot declare two methods with the same name. Every
/// name-keyed later pass (side-effect summary, private-method lookup, the
/// affine consumption fixpoint, stack lowering) assumes one body per name; with
/// two they disagree, and the consumption fixpoint can oscillate. Anchored on
/// each repeat.
fn checkDuplicateMethods(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    for (contract.methods) |m| {
        const gop = try seen.getOrPut(allocator, m.name);
        if (!gop.found_existing) continue;
        const msg = try std.fmt.allocPrint(allocator, "method '{s}' is already declared in this contract and cannot be re-declared", .{m.name});
        try errors.append(allocator, .{ .message = msg, .location = m.source_loc, .severity = .@"error", .owned_message = true });
    }
}

/// F-0176: a contract cannot declare two properties with the same name, and a
/// method (constructor and private helpers included) cannot declare two
/// parameters with the same name. Both are resolved by name after the parser,
/// so the second declaration silently stood in for the first. Anchored on each
/// repeat (a parameter on its method; the constructor on its super() call).
fn checkDuplicatePropertiesAndParams(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var props: std.StringHashMapUnmanaged(void) = .empty;
    defer props.deinit(allocator);
    for (contract.properties) |p| {
        const gop = try props.getOrPut(allocator, p.name);
        if (!gop.found_existing) continue;
        const msg = try std.fmt.allocPrint(allocator, "property '{s}' is already declared in this contract and cannot be re-declared", .{p.name});
        try errors.append(allocator, .{ .message = msg, .location = p.source_loc, .severity = .@"error", .owned_message = true });
    }
    try checkDuplicateParams(allocator, "constructor", contract.constructor.params, contract.constructor.super_loc, errors);
    for (contract.methods) |m| {
        try checkDuplicateParams(allocator, m.name, m.params, m.source_loc, errors);
    }
}

fn checkDuplicateParams(
    allocator: Allocator,
    method_name: []const u8,
    params: []const types.ParamNode,
    loc: ?SourceLocation,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(allocator);
    for (params) |p| {
        const gop = try seen.getOrPut(allocator, p.name);
        if (!gop.found_existing) continue;
        const msg = try std.fmt.allocPrint(allocator, "parameter '{s}' is already declared in method '{s}' and cannot be re-declared", .{ p.name, method_name });
        try errors.append(allocator, .{ .message = msg, .location = loc, .severity = .@"error", .owned_message = true });
    }
}

/// F-0033: a private method cannot capture a call the source spells as a
/// built-in. The type checker resolves a bare call `f(...)` to the builtin;
/// ANF lowering resolves the same name to a method when one exists. Surface
/// parsers make the two names collide where the author wrote them differently
/// (`def _check_sig` vs `check_sig(...)`, a method `checkSig` vs
/// `runar.CheckSig(...)`), and the contract compiled to the helper's body with
/// no OP_CHECKSIG. Names are compared ignoring case and underscores (see
/// `builtin_arity.isBuiltinLookalikeName`). Two rules, keyed on the source
/// format:
///
///   - `.runar.py` / `.runar.rs` / `.runar.go` / `.runar.move`: a method is
///     called through its receiver there, so a bare callee is the built-in.
///     Refuse the bare call when a private method is spelled the same way.
///     The helper stays legal while it is only called through the receiver.
///   - `.runar.zig` / `.runar.rb` / `.runar.sol` / `.runar.java`: a bare name
///     there can also call an own method, and several tiers' parsers rewrite
///     it into a receiver call before this pass, so the call cannot be told
///     apart there. Refuse the private method at its declaration.
///
/// F-0187: on the call-site formats a surface's builtin alias spellings
/// (`reverse_byte_string`, `bool_cast`, `int_to_str`, ...) are folded onto
/// their built-in before comparing (see `builtin_arity.surfaceLookalike`), so
/// a helper spelled like an alias is refused the same way in every tier.
///
/// `.runar.ts` is not covered here: names are exact there, and the type checker
/// refuses the bare call a private method would capture (F-0029).
fn checkBuiltinCapturedByPrivateMethod(
    allocator: Allocator,
    contract: ContractNode,
    format: []const u8,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const eql = std.mem.eql;
    const at_call = eql(u8, format, "py") or eql(u8, format, "rs") or eql(u8, format, "go") or eql(u8, format, "move");
    const at_declaration = eql(u8, format, "zig") or eql(u8, format, "rb") or eql(u8, format, "sol") or eql(u8, format, "java");
    if (!at_call and !at_declaration) return;

    for (contract.methods, 0..) |m, idx| {
        if (m.is_public or !builtin_arity.isSurfaceBuiltinLookalikeName(m.name, format)) continue;
        if (at_declaration) {
            const msg = try std.fmt.allocPrint(allocator, "Private method '{s}' is named like a built-in function (ignoring case and underscores), which a .runar.{s} source cannot tell apart from the built-in; rename the method.", .{ m.name, format });
            try errors.append(allocator, .{ .message = msg, .location = m.source_loc, .severity = .@"error", .owned_message = true });
            continue;
        }
        // One diagnostic per spelling: skip a later method spelled like an earlier one.
        var repeat = false;
        for (contract.methods[0..idx]) |prev| {
            if (!prev.is_public and builtin_arity.surfaceLookalike(prev.name, m.name, format)) repeat = true;
        }
        if (repeat) continue;
        for (contract.methods) |caller| {
            var hit: BareCallHit = .{ .location = caller.source_loc, .format = format };
            if (!findBareCallSpelledLike(caller.body, m.name, &hit)) continue;
            const msg = try std.fmt.allocPrint(allocator, "Private method '{s}' is named like a built-in function (ignoring case and underscores), so the call to '{s}' is ambiguous; rename the method.", .{ m.name, hit.callee });
            try errors.append(allocator, .{ .message = msg, .location = hit.location, .severity = .@"error", .owned_message = true });
            break;
        }
    }
}

const BareCallHit = struct { callee: []const u8 = "", location: ?SourceLocation = null, format: []const u8 = "" };

/// The first bare call (`f(...)`, not `x.f(...)`) in `stmts` whose callee is
/// spelled like `name`, ignoring case and underscores (and, F-0187, the
/// `hit.format` surface's builtin alias spellings).
fn findBareCallSpelledLike(stmts: []const Statement, name: []const u8, hit: *BareCallHit) bool {
    for (stmts) |stmt| {
        switch (stmt) {
            .expr_stmt => |e| {
                if (e.source_loc) |l| hit.location = l;
                if (exprHasBareCallSpelledLike(e.expr, name, hit)) return true;
            },
            .const_decl => |cd| {
                if (cd.source_loc) |l| hit.location = l;
                if (exprHasBareCallSpelledLike(cd.value, name, hit)) return true;
            },
            .let_decl => |ld| {
                if (ld.source_loc) |l| hit.location = l;
                if (ld.value) |v| {
                    if (exprHasBareCallSpelledLike(v, name, hit)) return true;
                }
            },
            .assign => |a| {
                if (a.source_loc) |l| hit.location = l;
                if (exprHasBareCallSpelledLike(a.value, name, hit)) return true;
            },
            .if_stmt => |if_s| {
                if (if_s.source_loc) |l| hit.location = l;
                if (exprHasBareCallSpelledLike(if_s.condition, name, hit)) return true;
                if (findBareCallSpelledLike(if_s.then_body, name, hit)) return true;
                if (if_s.else_body) |eb| {
                    if (findBareCallSpelledLike(eb, name, hit)) return true;
                }
            },
            .for_stmt => |fs| {
                if (fs.update) |u| {
                    if (findBareCallSpelledLike(&.{u.*}, name, hit)) return true;
                }
                if (findBareCallSpelledLike(fs.body, name, hit)) return true;
            },
            .assert_stmt => |a| {
                if (a.source_loc) |l| hit.location = l;
                if (exprHasBareCallSpelledLike(a.condition, name, hit)) return true;
            },
            .return_stmt => |r| {
                if (r.source_loc) |l| hit.location = l;
                if (r.value) |v| {
                    if (exprHasBareCallSpelledLike(v, name, hit)) return true;
                }
            },
        }
    }
    return false;
}

fn exprHasBareCallSpelledLike(expr: Expression, name: []const u8, hit: *BareCallHit) bool {
    switch (expr) {
        .call => |c| {
            if (builtin_arity.surfaceLookalike(c.callee, name, hit.format)) {
                hit.callee = c.callee;
                return true;
            }
            for (c.args) |arg| {
                if (exprHasBareCallSpelledLike(arg, name, hit)) return true;
            }
            return false;
        },
        .method_call => |mc| {
            for (mc.args) |arg| {
                if (exprHasBareCallSpelledLike(arg, name, hit)) return true;
            }
            return false;
        },
        .binary_op => |b| return exprHasBareCallSpelledLike(b.left, name, hit) or exprHasBareCallSpelledLike(b.right, name, hit),
        .unary_op => |u| return exprHasBareCallSpelledLike(u.operand, name, hit),
        .ternary => |t| return exprHasBareCallSpelledLike(t.condition, name, hit) or
            exprHasBareCallSpelledLike(t.then_expr, name, hit) or
            exprHasBareCallSpelledLike(t.else_expr, name, hit),
        .index_access => |ia| return exprHasBareCallSpelledLike(ia.object, name, hit) or exprHasBareCallSpelledLike(ia.index, name, hit),
        .increment => |inc| return exprHasBareCallSpelledLike(inc.operand, name, hit),
        .decrement => |dec| return exprHasBareCallSpelledLike(dec.operand, name, hit),
        .array_literal => |al| {
            for (al) |e| {
                if (exprHasBareCallSpelledLike(e, name, hit)) return true;
            }
            return false;
        },
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier, .property_access => return false,
    }
}

/// N-509: a local cannot be re-declared in the same scope (spec/grammar.md,
/// Statement Restrictions). A scope is one statement list -- a method or
/// constructor body, an if branch, an else branch, a loop body -- and a
/// method's parameters belong to its body's top-level list. A declaration in a
/// NESTED list that reuses an outer name (shadowing) is not a re-declaration;
/// the spec is silent on it and every tier lowers it as the renamed program.
/// The loop iterator lives in the loop header, not in the body list.
fn checkRedeclarations(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const Set = std.StringHashMapUnmanaged(void);
    const Checker = struct {
        a: Allocator,
        errs: *std.ArrayListUnmanaged(CompilerDiagnostic),

        fn decl(self: @This(), declared: *Set, name: []const u8, loc: ?SourceLocation) !void {
            const gop = try declared.getOrPut(self.a, name);
            if (!gop.found_existing) return;
            const msg = try std.fmt.allocPrint(self.a, "'{s}' is already declared in this scope and cannot be re-declared", .{name});
            try self.errs.append(self.a, .{ .message = msg, .location = loc, .severity = .@"error", .owned_message = true });
        }

        fn walk(self: @This(), stmts: []const Statement, declared: *Set, loc: ?SourceLocation) Allocator.Error!void {
            for (stmts) |stmt| switch (stmt) {
                .const_decl => |d| try self.decl(declared, d.name, d.source_loc orelse loc),
                .let_decl => |d| try self.decl(declared, d.name, d.source_loc orelse loc),
                .if_stmt => |i| {
                    try self.fresh(i.then_body, loc);
                    if (i.else_body) |e| try self.fresh(e, loc);
                },
                .for_stmt => |f| try self.fresh(f.body, loc),
                else => {},
            };
        }

        fn fresh(self: @This(), stmts: []const Statement, loc: ?SourceLocation) Allocator.Error!void {
            var inner: Set = .empty;
            defer inner.deinit(self.a);
            try self.walk(stmts, &inner, loc);
        }

        fn method(self: @This(), params: anytype, body: []const Statement, loc: ?SourceLocation) !void {
            var declared: Set = .empty;
            defer declared.deinit(self.a);
            for (params) |p| try declared.put(self.a, p.name, {});
            try self.walk(body, &declared, loc);
        }
    };
    const c = Checker{ .a = allocator, .errs = errors };
    try c.method(contract.constructor.params, contract.constructor.body, null);
    for (contract.methods) |m| try c.method(m.params, m.body, m.source_loc);
}

/// Free a ValidationResult previously returned by validate().
pub fn freeResult(allocator: Allocator, result: ValidationResult) void {
    // Diagnostics whose message was allocPrint'd carry `owned_message`; static
    // literals leave it false and must not be freed.
    for (result.errors) |d| if (d.owned_message) allocator.free(d.message);
    for (result.warnings) |d| if (d.owned_message) allocator.free(d.message);
    allocator.free(result.errors);
    allocator.free(result.warnings);
}

// ============================================================================
// Valid property types
// ============================================================================

/// Property types that are valid in Runar contracts. Void is explicitly excluded.
fn isValidPropertyType(t: RunarType) bool {
    return switch (t) {
        .bigint, .boolean, .byte_string, .pub_key, .sig, .sha256, .ripemd160,
        .addr, .sig_hash_preimage, .rabin_sig, .rabin_pub_key, .point,
        .p256_point, .p384_point,
        .fixed_array,
        => true,
        .void, .unknown, .op_code_type, .sig_hash_type, .this_ref => false,
        _ => false,
    };
}

/// The diagnostic every tier shares (R3-GK010-GAPS, generalised by D9).
pub const PREIMAGE_PROPERTY_FMT = "property '{s}' cannot hold a SigHashPreimage: a preimage stored in a property was fixed before the spending transaction existed, so it can never pass checkPreimage() and every field an extractor reads from it is unverified";

/// `SigHashPreimage`, or a FixedArray of it at any depth. A flat
/// FixedArray records its element type in `fixed_array_element`; a nested
/// `FixedArray<FixedArray<T, M>, N>` records `.fixed_array` there and the leaf
/// `T` in `fixed_array_leaf` (F-0634: only the element used to be checked, so
/// a grid of preimages passed).
fn holdsSigHashPreimage(prop: PropertyNode) bool {
    return prop.type_info == .sig_hash_preimage or
        (prop.type_info == .fixed_array and
            (prop.fixed_array_element == .sig_hash_preimage or
                prop.fixed_array_leaf == .sig_hash_preimage));
}

// ============================================================================
// Property validation
// ============================================================================

fn validateProperties(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
    warnings: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    for (contract.properties) |prop| {
        // Check for void type
        if (prop.type_info == .void) {
            try errors.append(allocator, .{
                .message = "property type 'void' is not valid",
                .severity = .@"error",
            });
        } else if (prop.type_info == .unknown) {
            // N-109: an unrecognised type name. `typeNodeToRunarType` collapses
            // every `custom_type` to `.unknown`, so this arm used to be guarded
            // OFF with `and prop.type_info != .unknown` and could never fire on
            // the case it was written for. The contract then ran all the way to
            // stack lowering, which refused it with `UnsupportedOperation` — no
            // type name, no source location, and three passes after the six
            // peer tiers refuse it in the validator.
            //
            // Message text matches the Go / Python / Ruby peers byte for byte;
            // `location` carries the field-name token so the CLI can print the
            // same `file:line:col:` prefix those tiers print.
            const loc = prop.source_loc;
            const spelled = if (prop.type_name.len > 0) prop.type_name else "<unknown>";
            if (loc) |l| {
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(
                        allocator,
                        "unsupported type '{s}' in property declaration at {s}:{d}",
                        .{ spelled, l.file, l.line },
                    ),
                    .location = l,
                    .severity = .@"error",
                    .owned_message = true,
                });
            } else {
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(
                        allocator,
                        "unsupported type '{s}' in property declaration",
                        .{spelled},
                    ),
                    .severity = .@"error",
                    .owned_message = true,
                });
            }
        } else if (!isValidPropertyType(prop.type_info)) {
            try errors.append(allocator, .{
                .message = "unsupported type in property declaration",
                .severity = .@"error",
            });
        }

        // R3-GK010-GAPS + D9: no property may hold a SigHashPreimage. A
        // readonly one is a constant in the locking script, and a sighash
        // preimage commits to the outpoint of the transaction that carries
        // that script; a mutable one was written by an earlier spend and
        // describes that transaction. Either way it was fixed before the
        // spending transaction existed, so checkPreimage() on it can never
        // pass and every field an extractor reads from it is unverified.
        // Refused at the declaration (before FixedArray expansion, so the
        // name is the user's). The implicit txPreimage of
        // StatefulSmartContract is not a declared property and is unaffected.
        if (holdsSigHashPreimage(prop)) {
            try errors.append(allocator, .{
                .message = try std.fmt.allocPrint(allocator, PREIMAGE_PROPERTY_FMT, .{prop.name}),
                .location = prop.source_loc,
                .severity = .@"error",
                .owned_message = true,
            });
        }

        // FixedArray-specific validation
        if (prop.type_info == .fixed_array) {
            if (prop.fixed_array_length == 0) {
                try errors.append(allocator, .{
                    .message = "FixedArray length must be a positive integer",
                    .severity = .@"error",
                });
            }
            if (prop.fixed_array_element == .void) {
                try errors.append(allocator, .{
                    .message = "FixedArray element type cannot be 'void'",
                    .severity = .@"error",
                });
            }
            if (prop.initializer) |init_expr| {
                if (init_expr != .array_literal) {
                    try errors.append(allocator, .{
                        .message = "FixedArray property must use an array-literal initializer",
                        .severity = .@"error",
                    });
                } else if (!isArrayLiteralOfLiterals(init_expr)) {
                    try errors.append(allocator, .{
                        .message = "property initializer must be an array literal of literal values",
                        .severity = .@"error",
                    });
                }
            }
        } else if (prop.initializer) |init_expr| {
            // Property initializers are restricted to literal values. Mirrors
            // the TS validator in `02-validate.ts` and the Go peer in
            // `validator.go` — without this a non-literal default (e.g.
            // `1n + 2n`) compiled straight through to a deployable script.
            if (!isLiteralExpression(init_expr)) {
                try errors.append(allocator, .{
                    .message = "property initializer must be a literal value",
                    .severity = .@"error",
                });
            }
        }

        // N-414 (peer of TS F-265): the shape checks above never validate a
        // ByteString literal's HEX FORMAT. An odd-length initializer used to
        // surface two passes later as an opaque StackLowerFailed.
        if (prop.initializer) |init_expr| try validateInitializerHex(allocator, errors, init_expr);

        // V27: txPreimage is implicit in StatefulSmartContract
        if (contract.parent_class == .stateful_smart_contract and
            std.mem.eql(u8, prop.name, "txPreimage"))
        {
            try errors.append(allocator, .{
                .message = "'txPreimage' is an implicit property of StatefulSmartContract and must not be declared",
                .severity = .@"error",
            });
        }
    }

    // SmartContract (and the asm-escape-hatch UnsafeSmartContract) require all
    // properties to be readonly.
    if (contract.parent_class == .smart_contract or contract.parent_class == .unsafe_smart_contract) {
        for (contract.properties) |prop| {
            if (!prop.readonly) {
                try errors.append(allocator, .{
                    .message = "property in SmartContract must be declared readonly",
                    .severity = .@"error",
                });
            }
        }
    }

    // V26: Warn if StatefulSmartContract has no mutable properties
    if (contract.parent_class == .stateful_smart_contract) {
        var has_mutable = false;
        for (contract.properties) |prop| {
            if (!prop.readonly) {
                has_mutable = true;
                break;
            }
        }
        if (!has_mutable) {
            try warnings.append(allocator, .{
                .message = "StatefulSmartContract has no mutable properties; consider using SmartContract instead",
                .severity = .warning,
            });
        }
    }
}

// ============================================================================
// Constructor validation
// ============================================================================

/// N-414: hex-format check for the ByteString literals of a property
/// initializer (the literal itself, the argument of `toByteString(...)`, and
/// array-literal elements). Same two messages as the TS validator.
fn validateInitializerHex(
    allocator: Allocator,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
    expr: Expression,
) !void {
    switch (expr) {
        .literal_bytes => |lit| try checkByteStringHex(allocator, errors, lit.value, lit.location),
        .call => |c| for (c.args) |a| try validateInitializerHex(allocator, errors, a),
        .array_literal => |els| for (els) |el| try validateInitializerHex(allocator, errors, el),
        else => {},
    }
}

/// The TS validator's `bytestring_literal` arm, shared by property
/// initializers and method bodies (N-429). Odd length is checked BEFORE the
/// hex alphabet, and the length is TS's `String.length` -- UTF-16 code units
/// -- so a non-ASCII literal such as `"\u{e9}"` reports `odd length (1)` as TS
/// does rather than `non-hex` (its UTF-8 form is 2 bytes). Input that is not
/// valid UTF-8 falls back to its byte count.
fn checkByteStringHex(
    allocator: Allocator,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
    val: []const u8,
    location: ?types.SourceLocation,
) !void {
    if (val.len == 0) return;
    const units = utf16Len(val);
    if (units % 2 != 0) {
        try errors.append(allocator, .{
            .message = try std.fmt.allocPrint(
                allocator,
                "ByteString literal '{s}' has odd length ({d}) \u{2014} hex strings must have an even number of characters",
                .{ val, units },
            ),
            .location = location,
            .severity = .@"error",
            .owned_message = true,
        });
        return;
    }
    for (val) |c| {
        if (!std.ascii.isHex(c)) {
            try errors.append(allocator, .{
                .message = try std.fmt.allocPrint(
                    allocator,
                    "ByteString literal '{s}' contains non-hex characters \u{2014} only 0-9, a-f, A-F are allowed",
                    .{val},
                ),
                .location = location,
                .severity = .@"error",
                .owned_message = true,
            });
            return;
        }
    }
}

/// Length of `s` in UTF-16 code units (JS `String.length`); `s.len` when `s`
/// is not valid UTF-8.
fn utf16Len(s: []const u8) usize {
    var n: usize = 0;
    var it = (std.unicode.Utf8View.init(s) catch return s.len).iterator();
    while (it.nextCodepoint()) |cp| n += if (cp >= 0x10000) 2 else 1;
    return n;
}

/// A comparison whose result is lost when `expr` is a statement, also under
/// `!`, in `&&` / `||`, in a ternary arm or returned by a method that `expr`
/// calls (F-0717). A call to a boolean built-in counts too. `seen` holds the
/// methods already looked at; calls are ignored when it is null.
fn dropsComparison(allocator: Allocator, contract: ContractNode, expr: Expression, seen: ?*StringSet) !bool {
    return switch (expr) {
        .binary_op => |b| switch (b.op) {
            .eq, .neq, .lt, .gt, .lte, .gte => true,
            .and_op, .or_op => try dropsComparison(allocator, contract, b.left, seen) or
                try dropsComparison(allocator, contract, b.right, seen),
            else => false,
        },
        .unary_op => |u| u.op == .not and try dropsComparison(allocator, contract, u.operand, seen),
        .ternary => |t| try dropsComparison(allocator, contract, t.then_expr, seen) or
            try dropsComparison(allocator, contract, t.else_expr, seen),
        .call, .method_call => {
            const visited = seen orelse return false;
            if (builtinResult(expr) == .boolean) return true;
            const name = calledName(expr) orelse return false;
            if (visited.contains(name)) return false;
            try visited.put(allocator, name, {});
            for (contract.methods) |m| {
                if (std.mem.eql(u8, m.name, name)) return returnsComparison(allocator, contract, m.body, visited);
            }
            return false;
        },
        else => false,
    };
}

/// The name in `this.m(...)` or `m(...)`.
fn calledName(expr: Expression) ?[]const u8 {
    return switch (expr) {
        .call => |c| c.callee,
        .method_call => |mc| if (std.mem.eql(u8, mc.object, "this")) mc.method else null,
        else => null,
    };
}

fn returnsComparison(allocator: Allocator, contract: ContractNode, body: []const Statement, seen: *StringSet) error{OutOfMemory}!bool {
    for (body) |stmt| {
        const found = switch (stmt) {
            .return_stmt => |r| if (r.value) |v| try dropsComparison(allocator, contract, v, seen) else false,
            .if_stmt => |f| try returnsComparison(allocator, contract, f.then_body, seen) or
                (if (f.else_body) |eb| try returnsComparison(allocator, contract, eb, seen) else false),
            .for_stmt => |f| try returnsComparison(allocator, contract, f.body, seen),
            else => false,
        };
        if (found) return true;
    }
    return false;
}

/// Built-ins that return a value but also fail the script for some arguments, so
/// a statement still checks something. So do the curve, field and Merkle ones.
const asserting_builtins = std.StaticStringMap(void).initComptime(.{
    .{"safediv"},        .{"safemod"},      .{"pow"},                     .{"sqrt"},
    .{"gcd"},            .{"log2"},         .{"sha256Compress"},          .{"sha256Finalize"},
    .{"blake3Compress"}, .{"reverseBytes"}, .{"extractPrevOutputScript"}, .{"currentBlockHeight"},
});

/// What the result of a built-in call is good for; `.none` when `expr` is
/// another expression or may stand alone (F-0717).
fn builtinResult(expr: Expression) enum { none, boolean, value } {
    const name = if (expr == .call) expr.call.callee else return .none;
    const ret = typecheck.builtinReturnType(name) orelse return .none;
    // The rule for an unchecked preimage refuses a dropped checkPreimage(...).
    if (ret == .void or std.mem.eql(u8, name, "checkPreimage")) return .none;
    if (ret == .boolean) return .boolean;
    if (asserting_builtins.has(name)) return .none;
    if (std.mem.eql(u8, name, "ecModReduce")) return .value;
    for ([_][]const u8{ "ec", "p256", "p384", "bb", "kb", "bn254", "merkleRoot" }) |prefix| {
        if (std.mem.startsWith(u8, name, prefix)) return .none;
    }
    return .value;
}

/// Only a call, `++` or `--` does something as a statement (F-0717).
fn hasEffect(expr: Expression) bool {
    return switch (expr) {
        .call, .method_call, .increment, .decrement => true,
        else => false,
    };
}

/// `a && this.f()`, `c ? this.f() : 0n`: a call that does something behind a
/// condition (F-0717).
fn guardsCall(allocator: Allocator, contract: ContractNode, expr: Expression) error{OutOfMemory}!bool {
    return switch (expr) {
        .ternary => |t| try actsBehindCondition(allocator, contract, t.then_expr) or
            try actsBehindCondition(allocator, contract, t.else_expr),
        .binary_op => |b| (b.op == .and_op or b.op == .or_op) and try actsBehindCondition(allocator, contract, b.right),
        else => false,
    };
}

fn actsBehindCondition(allocator: Allocator, contract: ContractNode, expr: Expression) error{OutOfMemory}!bool {
    if (try guardsCall(allocator, contract, expr)) return true;
    if (!hasEffect(expr) or builtinResult(expr) != .none) return false;
    var seen: StringSet = .empty;
    defer seen.deinit(allocator);
    return !try dropsComparison(allocator, contract, expr, &seen);
}

/// Refuses a result that nothing reads (F-0717): anything without an effect as a
/// statement, and a comparison or a boolean call in `_ = ` / `let _ = `.
fn checkUnread(
    allocator: Allocator,
    contract: ContractNode,
    expr: Expression,
    loc: ?types.SourceLocation,
    is_statement: bool,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const unused_value = "expression value has no effect; assert it or remove it";
    var seen: StringSet = .empty;
    defer seen.deinit(allocator);
    const message = if (is_statement and try guardsCall(allocator, contract, expr))
        "a call guarded by '&&', '||' or '? :' is not a statement; use an if statement"
    else if (try dropsComparison(allocator, contract, expr, &seen))
        if (calledName(expr)) |name|
            try std.fmt.allocPrint(allocator, "result of '{s}' has no effect; did you mean assert({s}(...))?", .{ name, name })
        else if (try dropsComparison(allocator, contract, expr, null))
            "comparison has no effect; did you mean assert(a == b)?"
        else
            unused_value
    else if (is_statement and builtinResult(expr) == .value)
        try std.fmt.allocPrint(allocator, "result of '{s}' has no effect; use it or remove it", .{expr.call.callee})
    else if (is_statement and !hasEffect(expr))
        unused_value
    else
        return;
    try errors.append(allocator, .{ .message = message, .location = loc, .severity = .@"error" });
}

/// `_ = e` on .go and `let _ = e` on .rs and .move; the .rs and .move parsers
/// turn `_` into "".
fn isBlank(name: []const u8, loc: ?types.SourceLocation) bool {
    if (name.len != 0 and !std.mem.eql(u8, name, "_")) return false;
    const file = (loc orelse return false).file;
    return std.ascii.endsWithIgnoreCase(file, ".runar.go") or
        std.ascii.endsWithIgnoreCase(file, ".runar.rs") or std.ascii.endsWithIgnoreCase(file, ".runar.move");
}

/// F-0717: refuses an expression statement that has no effect.
/// N-429: hex-format check for every ByteString literal in a method body,
/// mirroring the TS `validateExpression` walk. `asm(...)` calls are skipped:
/// their body literal is validated by `checkAsmCall` under its own messages.
fn walkStatementForHex(
    allocator: Allocator,
    contract: ContractNode,
    stmt: Statement,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (stmt) {
        .expr_stmt => |e| {
            try checkUnread(allocator, contract, e.expr, e.source_loc, true, errors);
            try walkExprForHex(allocator, e.expr, errors);
        },
        .const_decl => |cd| {
            if (isBlank(cd.name, cd.source_loc)) try checkUnread(allocator, contract, cd.value, cd.source_loc, false, errors);
            try walkExprForHex(allocator, cd.value, errors);
        },
        .let_decl => |ld| if (ld.value) |v| {
            if (isBlank(ld.name, ld.source_loc)) try checkUnread(allocator, contract, v, ld.source_loc, false, errors);
            try walkExprForHex(allocator, v, errors);
        },
        .assign => |a| {
            if (isBlank(a.target, a.source_loc)) try checkUnread(allocator, contract, a.value, a.source_loc, false, errors);
            try walkExprForHex(allocator, a.value, errors);
        },
        .if_stmt => |if_s| {
            try walkExprForHex(allocator, if_s.condition, errors);
            for (if_s.then_body) |s| try walkStatementForHex(allocator, contract, s, errors);
            if (if_s.else_body) |eb| {
                for (eb) |s| try walkStatementForHex(allocator, contract, s, errors);
            }
        },
        .for_stmt => |fs| {
            // The loop rules judge the update clause itself.
            if (fs.update) |u| switch (u.*) {
                .expr_stmt => |e| try walkExprForHex(allocator, e.expr, errors),
                else => try walkStatementForHex(allocator, contract, u.*, errors),
            };
            for (fs.body) |s| try walkStatementForHex(allocator, contract, s, errors);
        },
        .assert_stmt => |a| try walkExprForHex(allocator, a.condition, errors),
        .return_stmt => |opt_r| {
            const opt = opt_r.value;
            if (opt) |e| try walkExprForHex(allocator, e, errors);
        },
    }
}

fn walkExprForHex(
    allocator: Allocator,
    expr: Expression,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (expr) {
        .literal_bytes => |lit| try checkByteStringHex(allocator, errors, lit.value, lit.location),
        .call => |c| {
            if (std.mem.eql(u8, c.callee, "asm")) return;
            for (c.args) |arg| try walkExprForHex(allocator, arg, errors);
        },
        .method_call => |mc| {
            for (mc.args) |arg| try walkExprForHex(allocator, arg, errors);
        },
        .binary_op => |b| {
            try walkExprForHex(allocator, b.left, errors);
            try walkExprForHex(allocator, b.right, errors);
        },
        .unary_op => |u| try walkExprForHex(allocator, u.operand, errors),
        .ternary => |t| {
            try walkExprForHex(allocator, t.condition, errors);
            try walkExprForHex(allocator, t.then_expr, errors);
            try walkExprForHex(allocator, t.else_expr, errors);
        },
        .index_access => |ia| {
            try walkExprForHex(allocator, ia.object, errors);
            try walkExprForHex(allocator, ia.index, errors);
        },
        .increment => |inc| try walkExprForHex(allocator, inc.operand, errors),
        .decrement => |dec| try walkExprForHex(allocator, dec.operand, errors),
        .array_literal => |al| {
            for (al) |e| try walkExprForHex(allocator, e, errors);
        },
        .literal_int, .literal_bigint, .literal_bool, .identifier, .property_access => {},
    }
}

/// Whether an expression is a literal allowed as a property initializer
/// (bigint, bool, bytestring, or a negated bigint literal). Mirrors the TS/Go
/// validator helpers.
fn isLiteralExpression(expr: Expression) bool {
    return switch (expr) {
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes => true,
        .unary_op => |u| u.op == .negate and switch (u.operand) {
            .literal_int, .literal_bigint => true,
            else => false,
        },
        // `toByteString('<hex>')` IS the ByteStringLiteral production -- see
        // spec/grammar.md section 11:
        //
        //     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
        //
        // 0e192af6 folded it in ANF lowering, which covers every EXPRESSION
        // position. This check runs on the AST, BEFORE ANF lowering, so an
        // initializer still arrives here as a call node and was refused -- in
        // the one position the `.runar.rs` surface needs it, since the Rust
        // DSL writes initializers as assignments inside `init()` that the
        // parser LIFTS into `PropertyNode.initializer`, and a bare
        // `"1976a914"` is a `&str` that cannot be assigned to a `ByteString`
        // (`Vec<u8>`).
        //
        // Accepting it here is only half the job: `extractLiteralValue` in
        // anf_lower.zig must UNWRAP the same shape, or the property validates
        // and then loses its default entirely.
        .call => isToByteStringLiteral(expr),
        else => false,
    };
}

/// Whether the expression is the `toByteString(<literal>)` ByteStringLiteral
/// production. Literal argument ONLY -- `toByteString(x)` for a non-literal
/// `x` is not this production and stays a non-literal initializer. Peer of the
/// TS helper of the same name in `02-validate.ts`.
pub fn isToByteStringLiteral(expr: Expression) bool {
    const c = switch (expr) {
        .call => |c| c,
        else => return false,
    };
    if (!std.mem.eql(u8, c.callee, "toByteString") or c.args.len != 1) return false;
    return c.args[0] == .literal_bytes;
}

/// Whether an expression is an array literal whose elements are all literal
/// values (recursively, for nested FixedArray initializers).
fn isArrayLiteralOfLiterals(expr: Expression) bool {
    const elements = switch (expr) {
        .array_literal => |els| els,
        else => return false,
    };
    for (elements) |el| {
        if (el == .array_literal) {
            if (!isArrayLiteralOfLiterals(el)) return false;
        } else if (!isLiteralExpression(el)) {
            return false;
        }
    }
    return true;
}

fn validateConstructor(
    allocator: Allocator,
    contract: ContractNode,
    mode: ConstructorValidationMode,
    format: []const u8,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const ctor = contract.constructor;
    // F-0635: when the source format is known, it alone decides Zig
    // constructor mode. The parameter-annotation guess (`isZigConstructor`)
    // is kept only for format-less callers (`validate`); applied to a known
    // non-Zig format it let one untyped parameter (`def __init__(self, a:
    // Bigint, b):`, Ruby's `def initialize(x)`) switch off the super()
    // requirement that the six other tiers enforce.
    const is_zig_constructor = mode == .zig or (format.len == 0 and isZigConstructor(ctor));

    if (ctor.super_not_first) {
        try errors.append(allocator, .{
            .message = "constructor must call super() as its first statement",
            .severity = .@"error",
        });
    } else if (!is_zig_constructor and ctor.params.len > 0 and ctor.super_args.len == 0) {
        try errors.append(allocator, .{
            .message = "constructor must call super() with all parameters",
            .severity = .@"error",
        });
    }

    for (contract.properties) |prop| {
        var assigned = false;
        for (ctor.assignments) |assignment| {
            if (std.mem.eql(u8, assignment.target, prop.name)) {
                assigned = true;
                break;
            }
        }
        // Properties with initializers don't need constructor assignments
        if (!assigned and prop.initializer == null) {
            try errors.append(allocator, .{
                .message = "property must be assigned in the constructor",
                .severity = .@"error",
            });
        }
    }

    // N-092: a FixedArray may not be a constructor PARAMETER.
    //
    // A property's deploy-time value reaches the script through a constructor
    // SLOT, and `expand_fixed_arrays.zig` is what turns a FixedArray PROPERTY
    // into the scalar siblings those slots can address. A constructor
    // PARAMETER has no such expansion, so the argument has nowhere to be
    // spliced: before this check the tier compiled such a contract to a full
    // stateful locking script with `constructorSlots: []` — deployable, with
    // state its own ABI claims to take an argument for and can never receive.
    //
    // The rule keys on the parameter's TYPE alone, not on the parent class:
    // ts / go / rust / python / java all refuse it on stateless contracts too.
    // Spelled to match the ts / rust / python / java wording verbatim, since
    // the cross-tier rejection gate compares diagnostics.
    for (ctor.params) |param| {
        if (param.type_info == .fixed_array) {
            try errors.append(allocator, .{
                .message = try std.fmt.allocPrint(
                    allocator,
                    "Constructor parameter '{s}' cannot be a FixedArray. Use initialized properties or pass each element as a separate parameter.",
                    .{param.name},
                ),
                .owned_message = true,
                .severity = .@"error",
            });
        }
        try rejectUnknownParamType(allocator, errors, param, "constructor", null, null);
    }

    // As in the six other tiers. A loop header (`i < k--`) is judged only here:
    // `ForStmt` keeps its start and bound as integers, so the check below
    // cannot see a write in them.
    for (ctor.body) |stmt| {
        try validateStatement(allocator, contract, stmt, errors);
        try walkStatementForHex(allocator, contract, stmt, errors);
    }

    try validateConstructorSlotBijection(allocator, contract, errors);
    try checkIgnoredConstructorWrites(allocator, contract, errors);
}

/// See constructor_writes.zig.
fn checkIgnoredConstructorWrites(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var writes: constructor_writes.Writes = .empty;
    defer writes.deinit(allocator);
    try constructor_writes.find(allocator, contract, &writes);
    for (writes.items) |w| {
        try errors.append(allocator, .{
            .message = switch (w.kind) {
                .write => try std.fmt.allocPrint(allocator, constructor_writes.MESSAGE_FMT, .{w.name}),
                .call => try std.fmt.allocPrint(allocator, constructor_writes.CALL_FMT, .{w.name}),
                .assertion => try allocator.dupe(u8, constructor_writes.ASSERT_MESSAGE),
                .output => try std.fmt.allocPrint(allocator, constructor_writes.OUTPUT_FMT, .{w.name}),
            },
            .owned_message = true,
            .severity = .@"error",
            .location = w.loc,
        });
    }
}

/// N-325: a parameter whose annotation names a type no tier recognises. Every
/// parser lowers an unrecognised name to `.unknown`, which the checker treats as
/// compatible with anything, so `c: TTT` used to compile. `spelled_type` is empty
/// for a missing annotation (the parsers diagnose that) and `StatefulContext` is
/// the explicit context parameter of the stateful surfaces, dropped by ANF lowering.
fn rejectUnknownParamType(
    allocator: std.mem.Allocator,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
    param: types.ParamNode,
    comptime kind: []const u8,
    method_name: ?[]const u8,
    location: ?types.SourceLocation,
) !void {
    if (param.spelled_type.len == 0) return;
    if (std.mem.eql(u8, param.spelled_type, "unknown") or std.mem.eql(u8, param.spelled_type, "StatefulContext")) return;
    const message = if (method_name) |m|
        try std.fmt.allocPrint(allocator, "type '{s}' of parameter '{s}' in {s} '{s}' is not a Rúnar type", .{ param.spelled_type, param.name, kind, m })
    else
        try std.fmt.allocPrint(allocator, "type '{s}' of parameter '{s}' in {s} is not a Rúnar type", .{ param.spelled_type, param.name, kind });
    try errors.append(allocator, .{ .message = message, .owned_message = true, .severity = .@"error", .location = location });
}

/// Distinct bare constructor parameters the constructor assigns to one
/// property, mirroring the TS `propToParams` map entry for that property: a
/// non-parameter assignment (an assigned literal is not a deploy-time
/// argument) RESETS the set.
const PropAssignment = struct {
    /// The constructor assigns the property at least once.
    present: bool,
    /// Number of DISTINCT parameters currently assigned (capped at 2).
    count: usize,
    /// The single parameter, when `count == 1`.
    param: ?[]const u8,
};

fn propAssignedParams(contract: ContractNode, prop_name: []const u8) PropAssignment {
    var out = PropAssignment{ .present = false, .count = 0, .param = null };
    for (contract.constructor.assignments) |a| {
        if (!std.mem.eql(u8, a.target, prop_name)) continue;
        out.present = true;
        switch (a.value) {
            .identifier => |name| {
                if (!isCtorParam(contract, name)) {
                    out.count = 0;
                    out.param = null;
                    continue;
                }
                if (out.param) |p| {
                    if (!std.mem.eql(u8, p, name)) out.count = 2;
                } else {
                    out.param = name;
                    out.count = 1;
                }
            },
            else => {
                out.count = 0;
                out.param = null;
            },
        }
    }
    return out;
}

fn isCtorParam(contract: ContractNode, name: []const u8) bool {
    for (contract.constructor.params) |p| {
        if (std.mem.eql(u8, p.name, name)) return true;
    }
    return false;
}

fn ctorParamIndex(contract: ContractNode, name: []const u8) ?usize {
    for (contract.constructor.params, 0..) |p, i| {
        if (std.mem.eql(u8, p.name, name)) return i;
    }
    return null;
}

/// Distinct properties a constructor parameter is assigned to, appended to
/// `out` in constructor-body order.
fn paramFedProps(
    allocator: Allocator,
    contract: ContractNode,
    param_name: []const u8,
    out: *std.ArrayListUnmanaged([]const u8),
) !void {
    for (contract.constructor.assignments) |a| {
        switch (a.value) {
            .identifier => |name| {
                if (!std.mem.eql(u8, name, param_name)) continue;
                var seen = false;
                for (out.items) |existing| {
                    if (std.mem.eql(u8, existing, a.target)) {
                        seen = true;
                        break;
                    }
                }
                if (!seen) try out.append(allocator, a.target);
            },
            else => {},
        }
    }
}

/// Enforce the NEW-002 invariant: every constructor parameter initialises
/// exactly one property that needs a deploy-time value, and the i-th parameter
/// initialises the i-th such property.
///
/// A property's deploy-time value comes from a constructor ARGUMENT, and the
/// artifact addresses those arguments POSITIONALLY: the ABI constructor params
/// come from the constructor SIGNATURE while a constructor slot's `paramIndex`
/// is an index into the properties with no `initialValue`, and the SDK splices
/// `constructorArgs[slot.paramIndex]` into the slot's bytes. Two independently
/// built lists, assumed to line up. Where they disagree a deploy argument lands
/// in ANOTHER property's slot, silently — a deployed contract authorising a
/// value the developer never passed for that property.
///
/// "Needs a deploy-time value" mirrors `constructorAssignsUniquely` in
/// `anf_lower.zig` exactly: a property carries a compile-time `initial_value`
/// iff it has an initializer the constructor does NOT override by assigning it
/// a bare parameter.
fn validateConstructorSlotBijection(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const ctor = contract.constructor;
    const before = errors.items.len;

    // (a) One parameter feeding several properties: only one of them could own
    // the argument, so the rest keep a default or deploy undefined.
    for (ctor.params) |param| {
        var fed: std.ArrayListUnmanaged([]const u8) = .empty;
        defer fed.deinit(allocator);
        try paramFedProps(allocator, contract, param.name, &fed);
        if (fed.items.len <= 1) continue;
        const joined = try std.mem.join(allocator, ", ", fed.items);
        defer allocator.free(joined);
        try errors.append(allocator, .{
            .message = try std.fmt.allocPrint(
                allocator,
                "constructor parameter '{s}' initialises more than one property ({s}). Each constructor parameter is spliced into exactly one property's deploy-time slot, so only the first would receive the argument. Declare one parameter per property.",
                .{ param.name, joined },
            ),
            .owned_message = true,
            .severity = .@"error",
        });
    }

    // (b) One property fed by several parameters — no single argument owns it.
    for (contract.properties) |prop| {
        const info = propAssignedParams(contract, prop.name);
        if (info.count <= 1) continue;
        try errors.append(allocator, .{
            .message = try std.fmt.allocPrint(
                allocator,
                "property '{s}' is assigned more than one constructor parameter. Each property that needs a deploy-time value corresponds to exactly one constructor parameter.",
                .{prop.name},
            ),
            .owned_message = true,
            .severity = .@"error",
        });
    }

    // (c) A property that needs a deploy-time value but whose constructor
    // assignment is not a parameter. A property assigned NOTHING is already
    // reported above, so it is skipped here rather than double-reported.
    for (contract.properties) |prop| {
        if (prop.initializer != null) continue;
        const info = propAssignedParams(contract, prop.name);
        if (!info.present or info.count >= 1) continue;
        try errors.append(allocator, .{
            .message = try std.fmt.allocPrint(
                allocator,
                "property '{s}' has no initializer and is not assigned a constructor parameter, so it has no deploy-time value. The constructor body is not compiled into the locking script — give the property a literal initializer or assign it a constructor parameter (this.{s} = {s}).",
                .{ prop.name, prop.name, prop.name },
            ),
            .owned_message = true,
            .severity = .@"error",
        });
    }

    // (d) A parameter that initialises nothing: its argument is dropped and,
    // because slots are positional, every later argument lands in the wrong slot.
    for (ctor.params) |param| {
        var fed: std.ArrayListUnmanaged([]const u8) = .empty;
        defer fed.deinit(allocator);
        try paramFedProps(allocator, contract, param.name, &fed);
        if (fed.items.len > 0) continue;
        try errors.append(allocator, .{
            .message = try std.fmt.allocPrint(
                allocator,
                "constructor parameter '{s}' does not initialise any property. Constructor arguments are spliced into property slots positionally, so an unused parameter drops its own argument and shifts every later one into the wrong property's slot. Assign it (this.{s} = {s}) or remove the parameter.",
                .{ param.name, param.name, param.name },
            ),
            .owned_message = true,
            .severity = .@"error",
        });
    }

    // (e) Order. Only meaningful once (a)-(d) hold, otherwise the positions
    // being compared are themselves the thing that is broken.
    if (errors.items.len != before) return;
    var slot: usize = 0;
    for (contract.properties) |prop| {
        const info = propAssignedParams(contract, prop.name);
        const single: ?[]const u8 = if (info.count == 1) info.param else null;
        if (prop.initializer != null and single == null) continue;
        if (single) |param| {
            const declared = ctorParamIndex(contract, param) orelse continue;
            if (declared != slot) {
                const abi_name = if (slot < ctor.params.len) ctor.params[slot].name else "?";
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(
                        allocator,
                        "property '{s}' occupies deploy-time slot {d}, but the constructor parameter that initialises it ('{s}') is declared at position {d}. Constructor arguments are spliced positionally, so the deployed script would carry argument {d} — advertised by the ABI as parameter '{s}' — in this property's slot. Declare the parameters in the same order as the properties they initialise.",
                        .{ prop.name, slot, param, declared, slot, abi_name },
                    ),
                    .owned_message = true,
                    .severity = .@"error",
                });
            }
        }
        slot += 1;
    }
}

fn isZigConstructor(ctor: ConstructorNode) bool {
    for (ctor.params) |param| {
        if (param.type_name.len == 0) return true;
    }
    return false;
}

// ============================================================================
// Method validation
// ============================================================================

fn validateMethods(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
    warnings: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    // A contract with no public methods has no spending entry points and
    // compiles to an empty script — never what the author meant (usually a
    // missing `public` modifier; methods default to private).
    var has_public = false;
    for (contract.methods) |method| {
        if (method.is_public) {
            has_public = true;
            break;
        }
    }
    if (!has_public) {
        try errors.append(allocator, .{
            .message = "Contract has no public methods — no spending entry points; add 'public' to at least one method",
            .severity = .@"error",
        });
    }

    for (contract.methods) |method| {
        // FixedArray may not appear as a method parameter.
        for (method.params) |p| {
            if (p.type_info == .fixed_array) {
                try errors.append(allocator, .{
                    .message = "FixedArray is not allowed as a method parameter",
                    .severity = .@"error",
                    .location = method.source_loc,
                });
            }
            try rejectUnknownParamType(allocator, errors, p, "method", method.name, method.source_loc);
            // F-0036: a parameter with no type annotation. Only the Python and
            // Ruby surfaces can spell one (`def m(this)`, `def m(x)` with no
            // `runar_public x: T`); it used to reach the ABI as a parameter of
            // type "" that no SDK can encode. `spelled_type` is empty when no
            // annotation was written and "unknown" when that word was.
            if (types.isUntypedParam(p)) {
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(allocator, "Parameter '{s}' in method '{s}' must have a type annotation", .{ p.name, method.name }),
                    .owned_message = true,
                    .severity = .@"error",
                    .location = method.source_loc,
                });
            }
        }

        // `return` is a PRIVATE-helper construct only (NEW-012).
        if (method.is_public) {
            var returns: usize = 0;
            countReturnStatements(method.body, &returns);
            var i: usize = 0;
            while (i < returns) : (i += 1) {
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(
                        allocator,
                        "public method '{s}' must not use `return`: public methods are spending entry points, they return void (spec/grammar.md:161) and must end with an assert() that encodes the spending condition (spec/grammar.md:162). R\u{00fa}nar has no early exit \u{2014} restructure the guard as an if/else, or move the logic into a private helper, where `return` is allowed.",
                        .{method.name},
                    ),
                    .owned_message = true,
                    .severity = .@"error",
                });
            }
        }

        // Public methods must end with an assert() call. For
        // StatefulSmartContract the compiler auto-injects the final assert.
        // For UnsafeSmartContract a terminal asm({..., out_arity: 1}) also
        // counts — either way the script must leave a truthy value on the
        // stack.
        if (method.is_public and contract.parent_class == .smart_contract) {
            if (!endsWithAssert(method.body)) {
                try errors.append(allocator, .{
                    .message = "public method must end with an assert() call",
                    .severity = .@"error",
                    .location = method.source_loc,
                });
            }
        }
        if (method.is_public and contract.parent_class == .unsafe_smart_contract) {
            if (!endsWithAssert(method.body) and !endsWithTerminalAsm(method.body)) {
                try errors.append(allocator, .{
                    .message = "public method in UnsafeSmartContract must end with an assert() call or a terminal asm({...}) with out_arity 1",
                    .severity = .@"error",
                    .location = method.source_loc,
                });
            }
        }

        // V24/V25: Warn on manual preimage/state-script boilerplate in StatefulSmartContract
        if (contract.parent_class == .stateful_smart_contract and method.is_public) {
            try warnManualPreimageUsage(allocator, method, warnings);
        }

        // #131: warn when a public method gates on extractLocktime but never
        // asserts the spending tx is non-final (extractSequence !== 0xffffffff).
        // Advisory only — no effect on emitted bytecode.
        if (method.is_public) {
            try warnLocktimeWithoutSequenceGuard(allocator, contract, method, warnings);
        }

        // Gate asm({...}) calls on UnsafeSmartContract + check structural args.
        try validateAsmUsage(allocator, contract, method, errors);

        // N-429: ByteString literal hex format (TS `validateExpression`).
        for (method.body) |stmt| try walkStatementForHex(allocator, contract, stmt, errors);

        // readonly properties may only be assigned in the constructor.
        try checkReadonlyWrites(allocator, contract, method, errors);

        // Validate for-loop bounds are compile-time constants
        for (method.body) |stmt| {
            try validateStatement(allocator, contract, stmt, errors);
        }
    }
}

/// Report every write to a `readonly` contract property in a method body.
///
/// spec/semantics.md:
///   <this.p = e, env, sigma> ==> ERROR: cannot assign to readonly property
///
/// The constructor is exempt — that is where every contract initialises its
/// readonly properties. In this tier `ConstructorNode` carries `assignments`
/// rather than statements, so constructor writes never reach the statement
/// walk and no explicit exemption is needed.
///
/// `Assign.target` is a bare name with the `this.` already stripped, so the
/// check keys off `Assign.target_is_property` (set by every surface parser)
/// rather than the name alone — otherwise a local shadowing a readonly
/// property name would be rejected, diverging from the other six tiers.
/// `this.p++` / `this.p--` carry a full `property_access` operand and are
/// matched structurally.
fn checkReadonlyWrites(
    allocator: Allocator,
    contract: ContractNode,
    method: MethodNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var has_readonly = false;
    for (contract.properties) |p| {
        if (p.readonly) {
            has_readonly = true;
            break;
        }
    }
    if (!has_readonly) return;

    try walkReadonlyWrites(allocator, contract, method.body, errors);
}

fn isReadonlyPropertyName(contract: ContractNode, name: []const u8) bool {
    for (contract.properties) |p| {
        if (std.mem.eql(u8, p.name, name)) return p.readonly;
    }
    return false;
}

/// Resolve the property a mutation expression operand writes to, unwrapping
/// index-access chains (`this.grid[i][j]`). Returns null for non-`this`
/// targets.
fn mutatedPropertyName(operand: Expression) ?[]const u8 {
    var node = operand;
    while (node == .index_access) node = node.index_access.object;
    return switch (node) {
        .property_access => |pa| pa.property,
        else => null,
    };
}

const READONLY_WRITE_MSG =
    "cannot assign to readonly property outside the constructor; " ++
    "readonly properties may only be assigned in the constructor";

fn walkReadonlyWrites(
    allocator: Allocator,
    contract: ContractNode,
    stmts: []const Statement,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    for (stmts) |stmt| {
        switch (stmt) {
            .assign => |a| {
                // F-0195: the parsers set `target` to the base property only
                // for a single index (`this.arr[i] = v`); for a nested one
                // (`this.grid[0][1] = v`) it is "unknown", so a write to a
                // readonly grid passed this check. Resolve the root of the
                // index chain instead.
                //
                // F-0195 round 2: a Solidity element write is bare
                // (`grid[0][1] = v`). Its parser rewrites the root of
                // `index_target` to `this.grid` but leaves
                // `target_is_property` false (the flag follows `target`,
                // "unknown" here), so the rule keys off a property root too.
                // A local array shadowing the property keeps an identifier
                // root and is not matched.
                const root_prop: ?[]const u8 = if (a.index_target) |ia|
                    mutatedPropertyName(.{ .index_access = ia })
                else
                    null;
                const written: []const u8 = root_prop orelse a.target;
                if ((a.target_is_property or root_prop != null) and isReadonlyPropertyName(contract, written)) {
                    // Name the offending property, as the other six tiers do
                    // ("cannot assign to readonly property 'x' ..."). A generic
                    // message is correct but makes a developer hunt for which
                    // write tripped it in a contract with several readonly
                    // properties. Allocator-owned, like the other allocPrint'd
                    // diagnostics in this file.
                    const msg = try std.fmt.allocPrint(
                        allocator,
                        "cannot assign to readonly property '{s}' outside the constructor; " ++
                            "readonly properties may only be assigned in the constructor",
                        .{written},
                    );
                    try errors.append(allocator, .{
                        .message = msg,
                        .severity = .@"error",
                        .owned_message = true,
                    });
                }
                try walkExprForReadonlyMutation(allocator, contract, a.value, errors);
            },
            .const_decl => |d| try walkExprForReadonlyMutation(allocator, contract, d.value, errors),
            .let_decl => |d| {
                if (d.value) |v| try walkExprForReadonlyMutation(allocator, contract, v, errors);
            },
            .expr_stmt => |e| try walkExprForReadonlyMutation(allocator, contract, e.expr, errors),
            .assert_stmt => |a| try walkExprForReadonlyMutation(allocator, contract, a.condition, errors),
            .return_stmt => |v_r| {
                const v = v_r.value;
                if (v) |e| try walkExprForReadonlyMutation(allocator, contract, e, errors);
            },
            .if_stmt => |if_s| {
                try walkExprForReadonlyMutation(allocator, contract, if_s.condition, errors);
                try walkReadonlyWrites(allocator, contract, if_s.then_body, errors);
                if (if_s.else_body) |eb| try walkReadonlyWrites(allocator, contract, eb, errors);
            },
            .for_stmt => |f| {
                if (f.update) |u| try walkReadonlyWrites(allocator, contract, u[0..1], errors);
                try walkReadonlyWrites(allocator, contract, f.body, errors);
            },
        }
    }
}

/// Flag `this.p++` / `this.p--` anywhere inside an expression.
fn walkExprForReadonlyMutation(
    allocator: Allocator,
    contract: ContractNode,
    expr: Expression,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (expr) {
        .increment => |inc| {
            if (mutatedPropertyName(inc.operand)) |name| {
                if (isReadonlyPropertyName(contract, name)) {
                    try errors.append(allocator, .{
                        .message = READONLY_WRITE_MSG,
                        .severity = .@"error",
                    });
                }
            }
            try walkExprForReadonlyMutation(allocator, contract, inc.operand, errors);
        },
        .decrement => |dec| {
            if (mutatedPropertyName(dec.operand)) |name| {
                if (isReadonlyPropertyName(contract, name)) {
                    try errors.append(allocator, .{
                        .message = READONLY_WRITE_MSG,
                        .severity = .@"error",
                    });
                }
            }
            try walkExprForReadonlyMutation(allocator, contract, dec.operand, errors);
        },
        .binary_op => |b| {
            try walkExprForReadonlyMutation(allocator, contract, b.left, errors);
            try walkExprForReadonlyMutation(allocator, contract, b.right, errors);
        },
        .unary_op => |u| try walkExprForReadonlyMutation(allocator, contract, u.operand, errors),
        .call => |c| {
            for (c.args) |a| try walkExprForReadonlyMutation(allocator, contract, a, errors);
        },
        .method_call => |mc| {
            for (mc.args) |a| try walkExprForReadonlyMutation(allocator, contract, a, errors);
        },
        .ternary => |t| {
            try walkExprForReadonlyMutation(allocator, contract, t.condition, errors);
            try walkExprForReadonlyMutation(allocator, contract, t.then_expr, errors);
            try walkExprForReadonlyMutation(allocator, contract, t.else_expr, errors);
        },
        .index_access => |ia| {
            try walkExprForReadonlyMutation(allocator, contract, ia.object, errors);
            try walkExprForReadonlyMutation(allocator, contract, ia.index, errors);
        },
        .array_literal => |els| {
            for (els) |e| try walkExprForReadonlyMutation(allocator, contract, e, errors);
        },
        else => {},
    }
}

const InjectedWriteCtx = struct {
    allocator: Allocator,
    contract: ContractNode,
    stateful: bool,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),

    fn isDeclared(self: InjectedWriteCtx, name: []const u8) bool {
        for (self.contract.properties) |p| {
            if (std.mem.eql(u8, p.name, name)) return true;
        }
        return false;
    }

    /// One sentence, shared verbatim by all seven tiers.
    fn report(self: InjectedWriteCtx, name: []const u8) !void {
        if (self.isDeclared(name) or !types.isInjectedParamName(name, self.stateful)) return;
        const msg = try std.fmt.allocPrint(
            self.allocator,
            "cannot assign to compiler-injected parameter '{s}'; it is read-only",
            .{name},
        );
        try self.errors.append(self.allocator, .{
            .message = msg,
            .severity = .@"error",
            .owned_message = true,
        });
    }
};

/// F-0171 (CL-BUG-059): refuse a write (`=`, `op=`, `++`, `--`) to a
/// parameter the compiler injects into a method, in the constructor and in
/// every method.
///
/// The readonly rule only knows DECLARED properties, and `txPreimage` is not
/// one, so `this.txPreimage = fake` lowered to `update_prop txPreimage` and
/// every later read of the parameter saw `fake` -- including the auto-injected
/// state-continuation check, which then compared the outputs against a
/// preimage the spender chose rather than the one checkPreimage verified.
///
/// `Assign.target` is the bare name for both a bare write and `this.<name>`
/// (index chains already resolved to their root), so it is checked by name. A
/// `++` / `--` operand is resolved through index access to an identifier or a
/// `this.<name>` property access. A name the contract declares as a property
/// is left to the rules that refuse declaring it.
fn checkInjectedParamWrites(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const ctx = InjectedWriteCtx{
        .allocator = allocator,
        .contract = contract,
        .stateful = contract.parent_class == .stateful_smart_contract,
        .errors = errors,
    };
    // Surfaces with a constructor body carry it in `body`; the synthesized
    // constructors carry only `assignments`.
    if (contract.constructor.body.len > 0) {
        try walkInjectedWrites(ctx, contract.constructor.body);
    } else {
        for (contract.constructor.assignments) |a| {
            try ctx.report(a.target);
            try walkExprForInjectedMutation(ctx, a.value);
        }
    }
    for (contract.methods) |m| try walkInjectedWrites(ctx, m.body);
}

fn walkInjectedWrites(ctx: InjectedWriteCtx, stmts: []const Statement) !void {
    for (stmts) |stmt| {
        switch (stmt) {
            .assign => |a| {
                try ctx.report(a.target);
                if (a.index_target) |it| try walkExprForInjectedMutation(ctx, it.index);
                try walkExprForInjectedMutation(ctx, a.value);
            },
            .const_decl => |d| try walkExprForInjectedMutation(ctx, d.value),
            .let_decl => |d| {
                if (d.value) |v| try walkExprForInjectedMutation(ctx, v);
            },
            .expr_stmt => |e| try walkExprForInjectedMutation(ctx, e.expr),
            .assert_stmt => |a| try walkExprForInjectedMutation(ctx, a.condition),
            .return_stmt => |v_r| {
                if (v_r.value) |e| try walkExprForInjectedMutation(ctx, e);
            },
            .if_stmt => |if_s| {
                try walkExprForInjectedMutation(ctx, if_s.condition);
                try walkInjectedWrites(ctx, if_s.then_body);
                if (if_s.else_body) |eb| try walkInjectedWrites(ctx, eb);
            },
            .for_stmt => |f| {
                if (f.update) |u| try walkInjectedWrites(ctx, u[0..1]);
                try walkInjectedWrites(ctx, f.body);
            },
        }
    }
}

/// The name a `++` / `--` operand writes, unwrapping index access: a bare
/// identifier or a `this.<name>` property access.
fn mutatedName(operand: Expression) ?[]const u8 {
    var node = operand;
    while (node == .index_access) node = node.index_access.object;
    return switch (node) {
        .identifier => |name| name,
        .property_access => |pa| if (std.mem.eql(u8, pa.object, "this")) pa.property else null,
        else => null,
    };
}

fn walkExprForInjectedMutation(ctx: InjectedWriteCtx, expr: Expression) !void {
    switch (expr) {
        .increment => |inc| {
            if (mutatedName(inc.operand)) |name| try ctx.report(name);
            try walkExprForInjectedMutation(ctx, inc.operand);
        },
        .decrement => |dec| {
            if (mutatedName(dec.operand)) |name| try ctx.report(name);
            try walkExprForInjectedMutation(ctx, dec.operand);
        },
        .binary_op => |b| {
            try walkExprForInjectedMutation(ctx, b.left);
            try walkExprForInjectedMutation(ctx, b.right);
        },
        .unary_op => |u| try walkExprForInjectedMutation(ctx, u.operand),
        .call => |c| {
            for (c.args) |a| try walkExprForInjectedMutation(ctx, a);
        },
        .method_call => |mc| {
            for (mc.args) |a| try walkExprForInjectedMutation(ctx, a);
        },
        .ternary => |t| {
            try walkExprForInjectedMutation(ctx, t.condition);
            try walkExprForInjectedMutation(ctx, t.then_expr);
            try walkExprForInjectedMutation(ctx, t.else_expr);
        },
        .index_access => |ia| {
            try walkExprForInjectedMutation(ctx, ia.object);
            try walkExprForInjectedMutation(ctx, ia.index);
        },
        .array_literal => |els| {
            for (els) |e| try walkExprForInjectedMutation(ctx, e);
        },
        else => {},
    }
}

/// Check if a method body ends with an asm({...}) call whose normalized
/// third positional arg (out_arity) is the integer literal 1. If/else
/// branches that both terminate in a terminal asm (or assert) also count,
/// mirroring the asserts-on-both-branches rule.
fn endsWithTerminalAsm(body: []const Statement) bool {
    if (body.len == 0) return false;
    const last = body[body.len - 1];
    return switch (last) {
        .expr_stmt => |expr| switch (expr.expr) {
            .call => |c| blk: {
                if (!std.mem.eql(u8, c.callee, "asm")) break :blk false;
                if (c.args.len != 3) break :blk false;
                break :blk switch (c.args[2]) {
                    .literal_int => |i| i == 1,
                    else => false,
                };
            },
            else => false,
        },
        .if_stmt => |if_s| {
            const then_ok = endsWithTerminalAsm(if_s.then_body) or endsWithAssert(if_s.then_body);
            const else_ok = if (if_s.else_body) |eb|
                (endsWithTerminalAsm(eb) or endsWithAssert(eb))
            else
                false;
            return then_ok and else_ok;
        },
        else => false,
    };
}

/// Walk a method body and validate every asm({...}) call:
///   - Reject any asm() outside an UnsafeSmartContract.
///   - Confirm the parser-normalised arg shape: (body, in_arity, out_arity)
///     where body is a ByteString literal with even-length hex and the
///     arities are non-negative bigint literals.
fn validateAsmUsage(
    allocator: Allocator,
    contract: ContractNode,
    method: MethodNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    for (method.body) |stmt| {
        try walkStatementForAsm(allocator, stmt, contract, errors);
    }
}

fn walkStatementForAsm(
    allocator: Allocator,
    stmt: Statement,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (stmt) {
        .expr_stmt => |e| try walkExprForAsm(allocator, e.expr, contract, errors),
        .const_decl => |cd| try walkExprForAsm(allocator, cd.value, contract, errors),
        .let_decl => |ld| {
            if (ld.value) |v| try walkExprForAsm(allocator, v, contract, errors);
        },
        .assign => |a| try walkExprForAsm(allocator, a.value, contract, errors),
        .if_stmt => |if_s| {
            try walkExprForAsm(allocator, if_s.condition, contract, errors);
            for (if_s.then_body) |s| try walkStatementForAsm(allocator, s, contract, errors);
            if (if_s.else_body) |eb| {
                for (eb) |s| try walkStatementForAsm(allocator, s, contract, errors);
            }
        },
        .for_stmt => |fs| {
            if (fs.update) |u| try walkStatementForAsm(allocator, u.*, contract, errors);
            for (fs.body) |s| try walkStatementForAsm(allocator, s, contract, errors);
        },
        .assert_stmt => |a| try walkExprForAsm(allocator, a.condition, contract, errors),
        .return_stmt => |opt_r| {
            const opt = opt_r.value;
            if (opt) |e| try walkExprForAsm(allocator, e, contract, errors);
        },
    }
}

fn walkExprForAsm(
    allocator: Allocator,
    expr: Expression,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (expr) {
        .call => |c| {
            if (std.mem.eql(u8, c.callee, "asm")) {
                try checkAsmCall(allocator, c, contract, errors);
            }
            for (c.args) |arg| try walkExprForAsm(allocator, arg, contract, errors);
        },
        .method_call => |mc| {
            for (mc.args) |arg| try walkExprForAsm(allocator, arg, contract, errors);
        },
        .binary_op => |b| {
            try walkExprForAsm(allocator, b.left, contract, errors);
            try walkExprForAsm(allocator, b.right, contract, errors);
        },
        .unary_op => |u| try walkExprForAsm(allocator, u.operand, contract, errors),
        .ternary => |t| {
            try walkExprForAsm(allocator, t.condition, contract, errors);
            try walkExprForAsm(allocator, t.then_expr, contract, errors);
            try walkExprForAsm(allocator, t.else_expr, contract, errors);
        },
        .index_access => |ia| {
            try walkExprForAsm(allocator, ia.object, contract, errors);
            try walkExprForAsm(allocator, ia.index, contract, errors);
        },
        .increment => |inc| try walkExprForAsm(allocator, inc.operand, contract, errors),
        .decrement => |dec| try walkExprForAsm(allocator, dec.operand, contract, errors),
        .array_literal => |al| {
            for (al) |e| try walkExprForAsm(allocator, e, contract, errors);
        },
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier, .property_access => {},
    }
}

fn checkAsmCall(
    allocator: Allocator,
    call: *const types.CallExpr,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    if (contract.parent_class != .unsafe_smart_contract) {
        try errors.append(allocator, .{
            .message = "'asm' is only available in contracts extending UnsafeSmartContract. Move the call into a class that extends UnsafeSmartContract.",
            .severity = .@"error",
        });
        return;
    }

    if (call.args.len != 3) {
        try errors.append(allocator, .{
            .message = "asm() expects exactly one object-literal argument { body, in_arity?, out_arity? }",
            .severity = .@"error",
        });
        return;
    }

    // Body must be a ByteString literal with even-length hex.
    switch (call.args[0]) {
        .literal_bytes => |body_lit| {
            const body = body_lit.value;
            if (body.len == 0) {
                try errors.append(allocator, .{
                    .message = "asm() body must be a non-empty hex string literal",
                    .severity = .@"error",
                });
            } else if (body.len % 2 != 0) {
                try errors.append(allocator, .{
                    .message = "asm() body has odd hex length; each opcode byte requires two hex characters",
                    .severity = .@"error",
                });
            } else {
                for (body) |c| {
                    const is_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f') or (c >= 'A' and c <= 'F');
                    if (!is_hex) {
                        try errors.append(allocator, .{
                            .message = "asm() body contains non-hex characters; only 0-9, a-f, A-F are allowed",
                            .severity = .@"error",
                        });
                        break;
                    }
                }
            }
        },
        else => try errors.append(allocator, .{
            .message = "asm() body must be a hex string literal",
            .severity = .@"error",
        }),
    }

    // in_arity must be a non-negative integer literal.
    switch (call.args[1]) {
        .literal_int => |i| {
            if (i < 0) try errors.append(allocator, .{
                .message = "asm() in_arity must be a non-negative integer literal",
                .severity = .@"error",
            }) else if (i > std.math.maxInt(i32)) try errors.append(allocator, .{
                // F-0003: the raw_script node carries an i32 arity; refuse
                // here rather than abort on the narrowing in ANF lowering.
                .message = "asm() in_arity is out of range for a compile-time integer (maximum 2147483647)",
                .severity = .@"error",
            });
        },
        else => try errors.append(allocator, .{
            .message = "asm() in_arity must be a non-negative integer literal",
            .severity = .@"error",
        }),
    }

    // out_arity must be a non-negative integer literal.
    var out_arity_val: ?i64 = null;
    switch (call.args[2]) {
        .literal_int => |i| {
            if (i < 0) try errors.append(allocator, .{
                .message = "asm() out_arity must be a non-negative integer literal",
                .severity = .@"error",
            }) else if (i > std.math.maxInt(i32)) try errors.append(allocator, .{
                // F-0003: see in_arity above.
                .message = "asm() out_arity is out of range for a compile-time integer (maximum 2147483647)",
                .severity = .@"error",
            }) else {
                out_arity_val = i;
            }
        },
        else => try errors.append(allocator, .{
            .message = "asm() out_arity must be a non-negative integer literal",
            .severity = .@"error",
        }),
    }

    // Expression-form asm<T>({...}) returns a value that flows into a let
    // binding — exactly ONE stack value, so out_arity must be 1.
    if (call.asm_return_type.len > 0) {
        if (out_arity_val) |v| {
            if (v != 1) {
                try errors.append(allocator, .{
                    .message = "Expression-form asm<T>() must have out_arity 1; only a single stack value can be bound to the result variable.",
                    .severity = .@"error",
                });
            }
        }
    }
}

/// Count every `return` in `body`, at any nesting depth (arms, loop bodies).
///
/// Enforces spec/grammar.md:161 ("Public methods MUST return `void`") and :162
/// ("Public methods MUST end with an `assert(...)` call as their final
/// statement"). spec/semantics.md gives `return` no early-exit meaning at all:
/// 4.6 defines it ONLY as "the value of this method is v" (the private-helper
/// inlining semantics), while 4.7 sequences statements UNCONDITIONALLY.
///
/// Lowering it as if it were the tail of an inlined helper produced two
/// different broken scripts (NEW-012): `return;` left the enclosing branch with
/// no result, so its arm yielded OP_0 and the whole script evaluated FALSE (an
/// unspendable UTXO from source that compiled clean); `return expr;` made the
/// returned value the branch result and hence the script's final truthiness, so
/// any truthy expr spent the contract WITHOUT reaching the guarding assert
/// (fail-OPEN). The Java tier has always rejected the valued form; this brings
/// the rule to every tier and covers the bare form too.
fn countReturnStatements(body: []const Statement, out: *usize) void {
    for (body) |stmt| {
        switch (stmt) {
            .return_stmt => out.* += 1,
            .if_stmt => |s| {
                countReturnStatements(s.then_body, out);
                if (s.else_body) |eb| countReturnStatements(eb, out);
            },
            .for_stmt => |s| countReturnStatements(s.body, out),
            else => {},
        }
    }
}

/// Check if a method body ends with an assert statement (or all branches of a
/// trailing if-statement end with assert).
fn endsWithAssert(body: []const Statement) bool {
    if (body.len == 0) return false;
    const last = body[body.len - 1];

    return switch (last) {
        .assert_stmt => true,
        .expr_stmt => |expr| isAssertCall(expr.expr),
        .if_stmt => |if_s| {
            const then_ok = endsWithAssert(if_s.then_body);
            const else_ok = if (if_s.else_body) |eb| endsWithAssert(eb) else false;
            return then_ok and else_ok;
        },
        else => false,
    };
}

/// Check if an expression is a call to assert().
///
/// F-0636: only the bare built-in call counts, as in the six other tiers
/// (TS `isAssertCall`: a call whose callee is the identifier `assert`). Every
/// surface parser lowers its own spelling of the built-in (`runar.assert`,
/// `runar.Assert`, `assert_`, `assertThat`, ...) to that call or to an
/// `assert_stmt`. A method call named `assert` (`this.assert(...)`, a private
/// helper) used to count too, so such a method passed here and was refused
/// only later, by the ANF-level check, with a different message.
fn isAssertCall(expr: Expression) bool {
    return switch (expr) {
        .call => |c| std.mem.eql(u8, c.callee, "assert"),
        else => false,
    };
}

// ---------------------------------------------------------------------------
// R-127 -- output intrinsics inside a loop body
// ---------------------------------------------------------------------------

/// The three intrinsics that register an output ref.
const output_intrinsic_names = [_][]const u8{ "addOutput", "addRawOutput", "addDataOutput" };

fn isOutputIntrinsicName(name: []const u8) bool {
    for (output_intrinsic_names) |n| {
        if (std.mem.eql(u8, n, name)) return true;
    }
    return false;
}

/// Where an output intrinsic was found, and how it was reached.
const IntrinsicSite = struct {
    intrinsic: []const u8,
    /// The private method it was reached through, if any.
    via: ?[]const u8 = null,
    location: ?SourceLocation = null,
};

/// The R-127 diagnostic (`{intrinsic}`, `{via clause}`), shared verbatim with
/// the other six tiers and with the pass-4 backstop in
/// `anf_lower.lowerForStatement` (N-006).
pub const LOOP_OUTPUT_INTRINSIC_FMT =
    "Output intrinsic '{s}'{s} cannot be called inside a loop body. A loop body " ++
    "lowers into its own scope whose declared outputs never reach the method's " ++
    "output list, so the continuation hash would commit to fewer outputs than the " ++
    "transaction actually creates: the spend is rejected by every shipped SDK and " ++
    "any successor it produces is unspendable. Move the call out of the loop.";

/// The N-049 diagnostic (`{intrinsic}`, `{via clause}`), shared verbatim with
/// the other six tiers (TS reference: `ternaryOutputIntrinsicDiagnostic` in
/// 02-validate.ts) and with the pass-4 backstop in `anf_lower.lowerTernaryExpr`.
pub const TERNARY_OUTPUT_INTRINSIC_FMT =
    "Output intrinsic '{s}'{s} cannot be called inside a conditional (ternary) expression arm. " ++
    "A ternary arm lowers into its own scope whose declared outputs never reach the method's " ++
    "output list, so the continuation hash would commit to fewer outputs than the transaction " ++
    "actually creates: a spender can drop the output and the honest spend is rejected. " ++
    "Use an if/else statement instead.";

/// Reject an output intrinsic in either arm of any ternary inside `expr`
/// (N-049). `anf_lower.lowerTernaryExpr` lowers each arm into a sub-context
/// whose output refs are dropped -- unlike the if-statement lowering, which
/// merges each arm's refs into the parent -- so the continuation hash would
/// omit the arm's output (EXT-2 TernaryToll: a spend dropping the payout was
/// accepted on every tier). Private helpers are followed because they are
/// inlined into the arm. A ternary that only selects values is untouched.
fn validateNoOutputIntrinsicInTernaryArm(
    allocator: Allocator,
    contract: ContractNode,
    expr: Expression,
    loc: ?SourceLocation,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) Allocator.Error!void {
    switch (expr) {
        .ternary => |t| {
            for ([_]Expression{ t.then_expr, t.else_expr }) |arm| {
                var seen: std.ArrayListUnmanaged([]const u8) = .empty;
                defer seen.deinit(allocator);
                if (try findOutputIntrinsicInExpr(allocator, contract, arm, loc, &seen)) |site| {
                    const via_clause = if (site.via) |v|
                        try std.fmt.allocPrint(allocator, " (reached through private method '{s}')", .{v})
                    else
                        try allocator.dupe(u8, "");
                    defer allocator.free(via_clause);
                    try errors.append(allocator, .{
                        .owned_message = true,
                        .message = try std.fmt.allocPrint(
                            allocator,
                            TERNARY_OUTPUT_INTRINSIC_FMT,
                            .{ site.intrinsic, via_clause },
                        ),
                        .severity = .@"error",
                        .location = loc,
                    });
                    break;
                }
            }
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, t.condition, loc, errors);
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, t.then_expr, loc, errors);
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, t.else_expr, loc, errors);
        },
        .call => |c| for (c.args) |a| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, a, loc, errors),
        .method_call => |mc| for (mc.args) |a| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, a, loc, errors),
        .binary_op => |b| {
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, b.left, loc, errors);
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, b.right, loc, errors);
        },
        .unary_op => |u| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, u.operand, loc, errors),
        .index_access => |ia| {
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, ia.object, loc, errors);
            try validateNoOutputIntrinsicInTernaryArm(allocator, contract, ia.index, loc, errors);
        },
        .increment => |inc| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, inc.operand, loc, errors),
        .decrement => |dec| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, dec.operand, loc, errors),
        .array_literal => |els| for (els) |el| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, el, loc, errors),
        else => {},
    }
}

/// The N-049 check over the expressions a statement owns directly; nested
/// bodies are reached through `validateStatement`'s own recursion.
fn validateNoOutputIntrinsicInTernaryArmsOfStatement(
    allocator: Allocator,
    contract: ContractNode,
    stmt: Statement,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) Allocator.Error!void {
    switch (stmt) {
        .expr_stmt => |e| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, e.expr, e.source_loc, errors),
        .const_decl => |d| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, d.value, d.source_loc, errors),
        .let_decl => |d| if (d.value) |v| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, v, d.source_loc, errors),
        .assign => |a| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, a.value, a.source_loc, errors),
        .assert_stmt => |a| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, a.condition, a.source_loc, errors),
        .return_stmt => |r| if (r.value) |v| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, v, null, errors),
        .if_stmt => |i| try validateNoOutputIntrinsicInTernaryArm(allocator, contract, i.condition, i.source_loc, errors),
        .for_stmt => {},
    }
}

/// The F-0172 diagnostic (`{name}`), shared verbatim with the other six tiers
/// (TS reference: `localWriteInConditionalArmDiagnostic` in 02-validate.ts).
pub const LOCAL_WRITE_IN_CONDITIONAL_ARM_FMT =
    "Local variable '{s}' cannot be changed by ++/-- inside a conditional (ternary) expression arm " ++
    "or the right operand of && / ||: a write there is not merged back into the enclosing scope, " ++
    "so the code after the expression would not see it. Use an if/else statement instead";

/// F-0172: refuse a `++` / `--` of a local (or parameter) inside a
/// conditional-expression arm -- a ternary's then/else arm or the right
/// operand of `&&` / `||`, at any depth below one. `anf_lower` lowers such an
/// arm (the `&&` / `||` operand desugars to a ternary) into its own
/// sub-context and, unlike the if-statement lowering, does not merge a local
/// rebound there back into the enclosing scope. The operand's root through any
/// index chain must be a bare identifier; a `this.<name>` property operand is
/// not a local write. Reads, pure arm expressions and a write in the ternary
/// CONDITION or the left operand of `&&` / `||` stay accepted.
fn validateNoLocalWriteInConditionalArm(
    allocator: Allocator,
    expr: Expression,
    in_arm: bool,
    loc: ?SourceLocation,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) Allocator.Error!void {
    switch (expr) {
        .ternary => |t| {
            try validateNoLocalWriteInConditionalArm(allocator, t.condition, in_arm, loc, errors);
            try validateNoLocalWriteInConditionalArm(allocator, t.then_expr, true, loc, errors);
            try validateNoLocalWriteInConditionalArm(allocator, t.else_expr, true, loc, errors);
        },
        .binary_op => |b| {
            try validateNoLocalWriteInConditionalArm(allocator, b.left, in_arm, loc, errors);
            const right_in_arm = in_arm or b.op == .and_op or b.op == .or_op;
            try validateNoLocalWriteInConditionalArm(allocator, b.right, right_in_arm, loc, errors);
        },
        .increment, .decrement => {
            const operand = switch (expr) {
                .increment => |inc| inc.operand,
                .decrement => |dec| dec.operand,
                else => unreachable,
            };
            if (in_arm) {
                var node = operand;
                while (node == .index_access) node = node.index_access.object;
                if (node == .identifier) {
                    try errors.append(allocator, .{
                        .owned_message = true,
                        .message = try std.fmt.allocPrint(allocator, LOCAL_WRITE_IN_CONDITIONAL_ARM_FMT, .{node.identifier}),
                        .severity = .@"error",
                        .location = loc,
                    });
                }
            }
            try validateNoLocalWriteInConditionalArm(allocator, operand, in_arm, loc, errors);
        },
        .call => |c| for (c.args) |a| try validateNoLocalWriteInConditionalArm(allocator, a, in_arm, loc, errors),
        .method_call => |mc| for (mc.args) |a| try validateNoLocalWriteInConditionalArm(allocator, a, in_arm, loc, errors),
        .unary_op => |u| try validateNoLocalWriteInConditionalArm(allocator, u.operand, in_arm, loc, errors),
        .index_access => |ia| {
            try validateNoLocalWriteInConditionalArm(allocator, ia.object, in_arm, loc, errors);
            try validateNoLocalWriteInConditionalArm(allocator, ia.index, in_arm, loc, errors);
        },
        .array_literal => |els| for (els) |el| try validateNoLocalWriteInConditionalArm(allocator, el, in_arm, loc, errors),
        else => {},
    }
}

/// The F-0172 check over every statement of the constructor and of every
/// method, nested bodies included (the TS validator walks both).
fn checkLocalWritesInConditionalArms(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) Allocator.Error!void {
    // The `super(...)` arguments live in `super_args`, outside `body`; the
    // other six tiers validate them as part of the constructor body.
    for (contract.constructor.super_args) |a| {
        try validateNoLocalWriteInConditionalArm(allocator, a, false, contract.constructor.super_loc, errors);
    }
    // Surfaces with a constructor body carry it in `body`; the synthesized
    // constructors carry only `assignments`.
    if (contract.constructor.body.len > 0) {
        try walkLocalWritesInConditionalArms(allocator, contract.constructor.body, errors);
    } else {
        for (contract.constructor.assignments) |a| {
            try validateNoLocalWriteInConditionalArm(allocator, a.value, false, null, errors);
        }
    }
    for (contract.methods) |m| try walkLocalWritesInConditionalArms(allocator, m.body, errors);
}

fn walkLocalWritesInConditionalArms(
    allocator: Allocator,
    stmts: []const Statement,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) Allocator.Error!void {
    for (stmts) |stmt| {
        switch (stmt) {
            .expr_stmt => |e| try validateNoLocalWriteInConditionalArm(allocator, e.expr, false, e.source_loc, errors),
            .const_decl => |d| try validateNoLocalWriteInConditionalArm(allocator, d.value, false, d.source_loc, errors),
            .let_decl => |d| if (d.value) |v| try validateNoLocalWriteInConditionalArm(allocator, v, false, d.source_loc, errors),
            .assign => |a| {
                // The outermost IndexAccess of the target: walk object AND
                // index, so an inner index of a nested target is reached.
                if (a.index_target) |it| try validateNoLocalWriteInConditionalArm(allocator, .{ .index_access = it }, false, a.source_loc, errors);
                try validateNoLocalWriteInConditionalArm(allocator, a.value, false, a.source_loc, errors);
            },
            .assert_stmt => |a| try validateNoLocalWriteInConditionalArm(allocator, a.condition, false, a.source_loc, errors),
            .return_stmt => |r| if (r.value) |v| try validateNoLocalWriteInConditionalArm(allocator, v, false, r.source_loc, errors),
            .if_stmt => |i| {
                try validateNoLocalWriteInConditionalArm(allocator, i.condition, false, i.source_loc, errors);
                try walkLocalWritesInConditionalArms(allocator, i.then_body, errors);
                if (i.else_body) |eb| try walkLocalWritesInConditionalArms(allocator, eb, errors);
            },
            .for_stmt => |f| try walkLocalWritesInConditionalArms(allocator, f.body, errors),
        }
    }
}

/// Reject an output intrinsic called inside a loop body (R-127).
///
/// `anf_lower` lowers a loop body into its own sub-context, which starts with a
/// fresh empty add-output ref list, and nothing propagates that list back to the
/// method context -- unlike the if-statement lowering, which concatenates each
/// arm's outputs into one ref precisely so the parent sees them. The
/// continuation hash is then built from whatever `addOutput` calls sit at the
/// method's TOP level while the loop's outputs are still emitted into the
/// transaction. Measured on a two-iteration loop before this check existed:
///
///   * loop only -- ts/go/rust/python blew up inside stack lowering ("method
///     parameter '_newAmount' is not on the stack at a post-consumption
///     reference"), zig/ruby emitted a covenant over the WRONG output set, java
///     emitted none. THIS tier was one of the two that silently shipped the
///     wrong covenant.
///   * loop + one top-level call -- compiled clean in every tier, and the ANF
///     continuation hashed exactly ONE leaf while three outputs were built.
///
/// A continuation committing to fewer outputs than the transaction creates is
/// spendable only by a hand-crafted transaction, is rejected by every shipped
/// SDK, and the successor it produces is permanently unspendable (CL-BUG-164).
///
/// Refusal rather than lowering: propagating the refs cannot work by name,
/// because the loop is unrolled at stack-lowering time and one body binding name
/// denotes N physical slots. A correct lowering means unrolling at ANF time, a
/// language feature with no golden behind it; refusing removes nothing that
/// works today.
///
/// The diagnostic text is shared VERBATIM with the other six tiers.
fn validateNoOutputIntrinsicInLoop(
    allocator: Allocator,
    contract: ContractNode,
    f: ForStmt,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var seen: std.ArrayListUnmanaged([]const u8) = .empty;
    defer seen.deinit(allocator);
    const site = try findOutputIntrinsic(allocator, contract, f.body, &seen) orelse return;

    const via_clause = if (site.via) |v|
        try std.fmt.allocPrint(allocator, " (reached through private method '{s}')", .{v})
    else
        try allocator.dupe(u8, "");
    defer allocator.free(via_clause);
    try errors.append(allocator, .{
        .owned_message = true,
        .message = try std.fmt.allocPrint(
            allocator,
            LOOP_OUTPUT_INTRINSIC_FMT,
            .{ site.intrinsic, via_clause },
        ),
        .severity = .@"error",
        .location = site.location orelse f.source_loc,
    });
}

/// The property/function name a call names, if any.
fn calleeProperty(expr: Expression) ?[]const u8 {
    return switch (expr) {
        .call => |c| c.callee,
        .method_call => |mc| mc.method,
        else => null,
    };
}

fn privateMethodNamed(contract: ContractNode, name: []const u8) ?MethodNode {
    for (contract.methods) |m| {
        if (!m.is_public and std.mem.eql(u8, m.name, name)) return m;
    }
    return null;
}

/// First output intrinsic reachable from `stmts`, following calls to private
/// methods: a public method that delegates `addOutput` to a private helper has
/// that helper INLINED at ANF time, so a helper called in a loop lands its
/// outputs in the loop's sub-context exactly as a direct call would.
fn findOutputIntrinsic(
    allocator: Allocator,
    contract: ContractNode,
    stmts: []const Statement,
    seen: *std.ArrayListUnmanaged([]const u8),
) Allocator.Error!?IntrinsicSite {
    for (stmts) |stmt| {
        if (try findOutputIntrinsicInStatement(allocator, contract, stmt, seen)) |site| return site;
    }
    return null;
}

fn findOutputIntrinsicInStatement(
    allocator: Allocator,
    contract: ContractNode,
    stmt: Statement,
    seen: *std.ArrayListUnmanaged([]const u8),
) Allocator.Error!?IntrinsicSite {
    return switch (stmt) {
        .expr_stmt => |e| findOutputIntrinsicInExpr(allocator, contract, e.expr, e.source_loc, seen),
        .const_decl => |d| findOutputIntrinsicInExpr(allocator, contract, d.value, d.source_loc, seen),
        .let_decl => |d| if (d.value) |v|
            findOutputIntrinsicInExpr(allocator, contract, v, d.source_loc, seen)
        else
            null,
        .assign => |a| findOutputIntrinsicInExpr(allocator, contract, a.value, a.source_loc, seen),
        .assert_stmt => |a| findOutputIntrinsicInExpr(allocator, contract, a.condition, a.source_loc, seen),
        .return_stmt => |r| if (r.value) |v|
            findOutputIntrinsicInExpr(allocator, contract, v, null, seen)
        else
            null,
        .if_stmt => |i| blk: {
            if (try findOutputIntrinsicInExpr(allocator, contract, i.condition, i.source_loc, seen)) |site| {
                break :blk site;
            }
            if (try findOutputIntrinsic(allocator, contract, i.then_body, seen)) |site| break :blk site;
            if (i.else_body) |eb| {
                if (try findOutputIntrinsic(allocator, contract, eb, seen)) |site| break :blk site;
            }
            break :blk null;
        },
        .for_stmt => |f| blk: {
            if (f.update) |u| {
                if (try findOutputIntrinsicInStatement(allocator, contract, u.*, seen)) |site| break :blk site;
            }
            break :blk try findOutputIntrinsic(allocator, contract, f.body, seen);
        },
    };
}

fn findOutputIntrinsicInExpr(
    allocator: Allocator,
    contract: ContractNode,
    expr: Expression,
    loc: ?SourceLocation,
    seen: *std.ArrayListUnmanaged([]const u8),
) Allocator.Error!?IntrinsicSite {
    if (calleeProperty(expr)) |name| {
        if (isOutputIntrinsicName(name)) {
            return IntrinsicSite{ .intrinsic = name, .location = loc };
        }
        if (privateMethodNamed(contract, name)) |helper| {
            var already = false;
            for (seen.items) |s| {
                if (std.mem.eql(u8, s, name)) already = true;
            }
            if (!already) {
                try seen.append(allocator, name);
                if (try findOutputIntrinsic(allocator, contract, helper.body, seen)) |nested| {
                    return IntrinsicSite{ .intrinsic = nested.intrinsic, .via = name, .location = loc };
                }
            }
        }
    }
    // An intrinsic can sit inside an argument list or an operand, not only as a
    // bare expression statement.
    switch (expr) {
        .call => |c| for (c.args) |a| {
            if (try findOutputIntrinsicInExpr(allocator, contract, a, loc, seen)) |site| return site;
        },
        .method_call => |mc| for (mc.args) |a| {
            if (try findOutputIntrinsicInExpr(allocator, contract, a, loc, seen)) |site| return site;
        },
        .binary_op => |b| {
            if (try findOutputIntrinsicInExpr(allocator, contract, b.left, loc, seen)) |site| return site;
            if (try findOutputIntrinsicInExpr(allocator, contract, b.right, loc, seen)) |site| return site;
        },
        .unary_op => |u| {
            if (try findOutputIntrinsicInExpr(allocator, contract, u.operand, loc, seen)) |site| return site;
        },
        // F-0177: a `++`/`--` operand can hide a call (`this.arr[this.h()]++`).
        .increment => |inc| {
            if (try findOutputIntrinsicInExpr(allocator, contract, inc.operand, loc, seen)) |site| return site;
        },
        .decrement => |dec| {
            if (try findOutputIntrinsicInExpr(allocator, contract, dec.operand, loc, seen)) |site| return site;
        },
        .ternary => |t| {
            if (try findOutputIntrinsicInExpr(allocator, contract, t.condition, loc, seen)) |site| return site;
            if (try findOutputIntrinsicInExpr(allocator, contract, t.then_expr, loc, seen)) |site| return site;
            if (try findOutputIntrinsicInExpr(allocator, contract, t.else_expr, loc, seen)) |site| return site;
        },
        .index_access => |ia| {
            if (try findOutputIntrinsicInExpr(allocator, contract, ia.object, loc, seen)) |site| return site;
            if (try findOutputIntrinsicInExpr(allocator, contract, ia.index, loc, seen)) |site| return site;
        },
        .array_literal => |els| for (els) |el| {
            if (try findOutputIntrinsicInExpr(allocator, contract, el, loc, seen)) |site| return site;
        },
        else => {},
    }
    return null;
}

/// The cross-tier loop-START diagnostic (N-137). Shared VERBATIM with the
/// other six tiers, which raise it from ANF lowering:
/// `extractLoopShape` in packages/runar-compiler/src/passes/04-anf-lower.ts,
/// `extractLoopShape` in compilers/go/frontend/anf_lower.go, and the Rust,
/// Python, Ruby and Java peers. This tier raises it earlier, in validation,
/// because its parsers discard the start expression rather than carrying it to
/// ANF; the user-visible sentence is identical either way.
pub const loop_start_diagnostic = "Cannot determine loop start at compile time. " ++
    "For-loop iterators must start at an integer literal.";

/// F-025: the BOUND's counterpart, for a bound that is a bare identifier (a
/// parameter or a local). The reference's `isCompileTimeConstant` lets an
/// identifier through pass 2 and `extractLoopShape` refuses it from ANF
/// lowering with this sentence; a `this.<prop>` bound is refused by pass 2
/// with the compile-time-constant sentence below instead. Same raise-early
/// reasoning as `loop_start_diagnostic`.
const loop_bound_ident_diagnostic = "Cannot determine loop bound at compile time. " ++
    "For-loop bounds must be integer literals.";

/// The cross-tier loop-update diagnostic. Shared VERBATIM with the other six
/// tiers — `compilers/rust/src/frontend/validator.rs` is the source of truth,
/// and `compilers/go/frontend/validator.go`,
/// `packages/runar-compiler/src/passes/02-validate.ts`,
/// `compilers/python/runar_compiler/frontend/validator.py`,
/// `compilers/ruby/lib/runar_compiler/frontend/validator.rb` and
/// `compilers/java/src/main/java/runar/compiler/passes/Validate.java` carry the
/// same string character for character. Per-tier diagnostic drift on the same
/// rejection is a recurring defect in this repo, so do not reword it here.
const loop_update_diagnostic = "For loop update must advance the loop variable by one (`i++`, `i--`, " ++
    "`i = i + 1n`, `i = i - 1n`). The unrolled loop carries only a start value and a " ++
    "unit step, so any other update clause -- a function call, a state mutation, or a " ++
    "non-unit step such as `i += 2` -- cannot be represented and would be discarded";

/// True when `expr` names the identifier the update is allowed to advance. A
/// property access, an index access or anything else is never accepted: those
/// are the side effects that used to be dropped.
fn isAllowedLoopVar(allowed: []const u8, expr: Expression) bool {
    return switch (expr) {
        .identifier => |name| std.mem.eql(u8, name, allowed),
        else => false,
    };
}

fn isLiteralOne(expr: Expression) bool {
    return switch (expr) {
        .literal_int => |v| v == 1,
        else => false,
    };
}

/// Whether the unrolled loop model can represent `update` (N-061 / R-065).
///
/// The ANF `loop` node carries exactly `{count, iterVar, start, step, body}`
/// and synthesizes the iterator on unrolled iteration k as `start + k*step`.
/// There is no slot for an arbitrary update statement, and this tier's parsers
/// derive the step from the COMPARISON DIRECTION alone — so every other update
/// clause was coerced to a unit step and discarded.
///
/// The accepted set is every shape the nine frontends actually synthesize:
/// `i++`/`i--`/`++i`/`--i`; the assignment spelling `i = i + 1` / `i = i - 1` /
/// `i = 1 + i` that `i += 1` becomes in the Solidity, Zig, Move and Java
/// parsers; and the effect-free no-op sentinel (a literal or a bare identifier)
/// that the while-shaped parsers synthesize when the source has no continue
/// expression at all -- but only on a loop whose condition does not test its
/// declared iterator (already refused by the condition rule). On a real
/// iterator a no-op update never advances it: `var i = 3; while (i < 5) : (i)`
/// compiled two laps over i = 3, 4 (N-116).
fn isRepresentableForUpdate(allowed: []const u8, update: Statement, accept_no_op_sentinel: bool) bool {
    return switch (update) {
        .expr_stmt => |e| switch (e.expr) {
            .increment => |inc| isAllowedLoopVar(allowed, inc.operand),
            .decrement => |dec| isAllowedLoopVar(allowed, dec.operand),
            // The no-op sentinel a while-shaped frontend synthesizes when the
            // source carries no continue expression. Reading a literal or a
            // bare identifier has no effect, so discarding it loses nothing --
            // on a loop the condition rule already refuses (N-116).
            .literal_int, .literal_bool, .identifier => accept_no_op_sentinel,
            else => false,
        },
        // `i += 1` / `i -= 1` arrive here as `i = i + 1` / `i = i - 1`.
        .assign => |a| blk: {
            if (a.target_is_property or !std.mem.eql(u8, a.target, allowed)) break :blk false;
            break :blk switch (a.value) {
                .binary_op => |bop| switch (bop.op) {
                    .add => (isAllowedLoopVar(allowed, bop.left) and isLiteralOne(bop.right)) or
                        (isLiteralOne(bop.left) and isAllowedLoopVar(allowed, bop.right)),
                    .sub => isAllowedLoopVar(allowed, bop.left) and isLiteralOne(bop.right),
                    else => false,
                },
                else => false,
            };
        },
        else => false,
    };
}

/// The step direction the loop's UPDATE clause expresses, or null when the
/// clause carries no direction at all.
///
/// Null means "no constraint": a surface whose step is implied by the syntax
/// (`for i in 0..N`, `range(N)`, a bare `while (c)`) arrives with `update ==
/// null`, and the while-shaped parsers synthesize an effect-free literal or
/// bare identifier as a no-op sentinel. Both are direction-free by
/// construction, so pairing either with a countdown comparison is legal.
/// Anything the loop model cannot represent at all is rejected separately by
/// `isRepresentableForUpdate`.
fn loopUpdateAscends(f: anytype) ?bool {
    const u = f.update orelse return null;
    return switch (u.*) {
        .expr_stmt => |e| switch (e.expr) {
            .increment => true,
            .decrement => false,
            else => null,
        },
        // `i += 1` / `i -= 1` arrive here as `i = i + 1` / `i = i - 1`.
        .assign => |a| switch (a.value) {
            .binary_op => |bop| switch (bop.op) {
                .add => true,
                .sub => false,
                else => null,
            },
            else => null,
        },
        else => null,
    };
}

/// Validate individual statements (currently checks for-loop bounds).
fn validateStatement(
    allocator: Allocator,
    contract: ContractNode,
    stmt: Statement,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    try validateNoOutputIntrinsicInTernaryArmsOfStatement(allocator, contract, stmt, errors);
    switch (stmt) {
        .for_stmt => |f| {
            // The parser collapses a for-loop bound to a concrete i64, but a
            // runtime bound (`i < this.x`) or an identifier bound (`i < N`)
            // is not unrollable and would otherwise silently become a
            // 0-iteration loop. Reject it here with the same diagnostic the
            // reference TS compiler emits — only genuine integer-literal bounds
            // compile. Issue #121: non-zero-start and countdown (`>`/`>=`)
            // loops with literal bounds remain supported (anf-lower binds
            // `iterVar = start + i*step` on each unrolled iteration).
            if (!f.bound_is_const) {
                try errors.append(allocator, .{
                    // F-0638: a literal bound too wide for an i64 is a
                    // constant; its refusal names the loop count or the
                    // range (`ForStmt.bound_oversize`), not this rule.
                    .message = if (f.bound_oversize) |m|
                        m
                    else if (f.bound_ident != null)
                        loop_bound_ident_diagnostic
                    else
                        "For loop bound must be a compile-time constant (literal or const variable)",
                    .severity = .@"error",
                    .location = if (f.bound_oversize != null) f.source_loc else null,
                });
            }
            // N-137: the START, same rule and the same reason. The unrolled
            // loop model synthesises iteration k as `start + k*step`, so a
            // runtime start cannot be represented — and every surface parser
            // here silently left `init_value` at its `0` default instead, so
            // `for (let i = start; i < 3n; i++)` compiled to byte-identical
            // output to `for (let i = 0n; …)`: a covenant over a sum the
            // source never computes, in this tier alone. The other six tiers
            // refuse it from anf-lowering; the message below is theirs, word
            // for word, so a user switching tiers reads the same sentence.
            if (!f.init_is_const) {
                try errors.append(allocator, .{
                    .message = loop_start_diagnostic,
                    .severity = .@"error",
                    .location = f.source_loc,
                });
            }
            // W4: the condition must test the ITERATOR. Only the bound was ever
            // looked at -- here and in all six peer tiers' `extractLoopShape`,
            // which computes `count = bound - start` and ignores the left-hand
            // side entirely. So `for (let i = 0n; i + 1n < 2n; i++)` unrolled
            // TWICE for a loop the source runs ONCE, executing an `else` arm the
            // source can never reach. Measured on @bsv/sdk Spend.validate() with
            // a vault whose signature check sits in the first lap and whose
            // second lap sets `authorized = true`: the phantom-lap loop ACCEPTED
            // an empty signature, while the semantically identical `i < 1n`
            // rejected it. Refusing is the fix -- evaluating a general condition
            // per iteration is a language extension. The message is the other
            // six tiers' sentence, word for word.
            if (!f.cond_tests_iter) {
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(
                        allocator,
                        "For loop condition must compare the loop variable '{s}' to a " ++
                            "compile-time constant (`{s} < 10n`). The unrolled loop binds the " ++
                            "iterator as `start + k*step` and takes its trip count from the " ++
                            "bound alone, so a condition whose left-hand side is anything else " ++
                            "-- a computed expression, or a different variable -- is not the " ++
                            "condition the loop actually evaluates",
                        .{ f.var_name, f.var_name },
                    ),
                    .severity = .@"error",
                    .location = f.source_loc,
                });
            }
            // W4 (found by the new N42 fixture, not by inspection): the
            // comparison DIRECTION must agree with the update. The other six
            // tiers refuse a mismatch inside loop-shape extraction --
            // "For loop counting up (i++) must use '<' or '<='" -- but this
            // tier resolves the shape in the PARSER, where `descending` comes
            // from the operator and the step sign comes from the update, and
            // nothing ever compared them. Measured on
            // conformance/negatives/N42-loop-direction-mismatch.runar.ts:
            //
            //   ts/go/rust/python/ruby/java   refuse
            //   zig                           exit 0, script `007c9c`
            //                                 (OP_0 OP_SWAP OP_NUMEQUAL)
            //
            // i.e. the loop body and every assertion in it were dropped from
            // the locking script with no diagnostic -- the same silent
            // zero-iteration collapse the Move countdown fold was fixed for.
            // The message is the other six tiers' sentence, word for word.
            // F-0257: a C-style header whose condition operator is not a
            // direction comparison (`i == 0n`, `i != 3n`) carries no bound the
            // unrolled loop can count to. `descending` / `inclusive` are
            // derived from the operator, so it read as `i < bound` and unrolled
            // zero times, dropping every assert in the body; the other six
            // tiers refuse it with the direction sentence below. Reported
            // instead of the direction check, whose `got` would name an
            // operator the source does not contain.
            const bad_cond_op: ?types.BinOperator = if (f.cond_op) |op| switch (op) {
                .lt, .lte, .gt, .gte => null,
                else => op,
            } else null;
            if (bad_cond_op) |op| {
                const ascends = loopUpdateAscends(f) orelse true;
                try errors.append(allocator, .{
                    .message = try std.fmt.allocPrint(
                        allocator,
                        "For loop counting {s} must use {s} (got '{s}').",
                        .{
                            if (ascends) "up (i++)" else "down (i--)",
                            if (ascends) "'<' or '<='" else "'>' or '>='",
                            op.toTsString(),
                        },
                    ),
                    .severity = .@"error",
                    .location = f.source_loc,
                });
            } else if (loopUpdateAscends(f)) |ascends| {
                if (ascends and f.descending) {
                    try errors.append(allocator, .{
                        .message = try std.fmt.allocPrint(
                            allocator,
                            "For loop counting up (i++) must use '<' or '<=' (got '{s}').",
                            .{if (f.inclusive) ">=" else ">"},
                        ),
                        .severity = .@"error",
                        .location = f.source_loc,
                    });
                } else if (!ascends and !f.descending) {
                    try errors.append(allocator, .{
                        .message = try std.fmt.allocPrint(
                            allocator,
                            "For loop counting down (i--) must use '>' or '>=' (got '{s}').",
                            .{if (f.inclusive) "<=" else "<"},
                        ),
                        .severity = .@"error",
                        .location = f.source_loc,
                    });
                }
            }
            // N-061 / R-065: reject any update clause the unrolled loop model
            // cannot represent. `null` means the surface syntax carries no
            // update at all (`for i in 0..N`, `range(N)`, a bare `while (c)`),
            // which is always representable.
            //
            // R-065 (second hole): "no update at all" was doing double duty.
            // A C-style three-part header has an update SLOT, and `for i :=
            // runar.Int(0); i < 5; {` — legal Go, update in the body — left it
            // empty. That arrived here as `update == null` too and sailed
            // straight through this `if`, so Zig unrolled it five times (114
            // hexchars) while all six peers refused the program. The AST now
            // records which of the two shapes produced the null, and only the
            // implied-step surfaces are exempt.
            if (f.update) |u| {
                // N-008: as in the reference, the update may advance the
                // declared iterator or the variable the condition tests (an
                // unfolded `.runar.zig` while carries the placeholder iterator).
                //
                // N-116: the no-op sentinel is tolerated only on a loop the
                // condition rule already refuses (placeholder iterator). On a
                // real iterator it never advances, yet the unrolled loop would
                // still step by one.
                const accept_sentinel = !f.cond_tests_iter;
                const via_cond = if (f.cond_lhs_name) |c| isRepresentableForUpdate(c, u.*, accept_sentinel) else false;
                if (!isRepresentableForUpdate(f.var_name, u.*, accept_sentinel) and !via_cond) {
                    try errors.append(allocator, .{
                        .message = loop_update_diagnostic,
                        .severity = .@"error",
                        .location = f.source_loc,
                    });
                }
            } else if (f.header_requires_update) {
                try errors.append(allocator, .{
                    .message = loop_update_diagnostic,
                    .severity = .@"error",
                    .location = f.source_loc,
                });
            }
            // R-127: an output intrinsic in the body never reaches
            // the method's output list, so the continuation would commit to
            // fewer outputs than the transaction creates. This tier was one of
            // the two that silently emitted the wrong covenant.
            try validateNoOutputIntrinsicInLoop(allocator, contract, f, errors);
            // F-0028: the loop variable is read-only in the body (see
            // loop_var_write.zig).
            {
                var writes: loop_var_write.Writes = .empty;
                defer writes.deinit(allocator);
                try loop_var_write.find(allocator, f.body, f.var_name, &writes);
                for (writes.items) |loc| {
                    try errors.append(allocator, .{
                        .owned_message = true,
                        .message = try std.fmt.allocPrint(allocator, loop_var_write.MESSAGE_FMT, .{f.var_name}),
                        .severity = .@"error",
                        .location = loc orelse f.source_loc,
                    });
                }
            }
            for (f.body) |s| try validateStatement(allocator, contract, s, errors);
        },
        .if_stmt => |if_s| {
            for (if_s.then_body) |s| try validateStatement(allocator, contract, s, errors);
            if (if_s.else_body) |eb| {
                for (eb) |s| try validateStatement(allocator, contract, s, errors);
            }
        },
        .assign => |a| try validateIndexAssignmentTarget(allocator, contract, a, errors),
        else => {},
    }
}

/// N-002 (F-013's rule, shared verbatim by all seven tiers): only a FixedArray
/// property is index-writable. Any other index target (a ByteString property,
/// a local, a parameter, a member-chained root) is left alone by
/// `expand_fixed_arrays` and ANF lowering lowers it as a READ, dropping the
/// write -- a deployable script whose state never changes. Reject it here with
/// a location instead. Every surface parser records an index-access LHS on
/// `index_target`, whatever its root.
fn validateIndexAssignmentTarget(
    allocator: Allocator,
    contract: ContractNode,
    a: types.Assign,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    const ia = a.index_target orelse return;
    var root = ia.object;
    while (root == .index_access) root = root.index_access.object;
    // F-0034: the receiver must be the contract. `x.arr[0] = v` names a
    // FixedArray property through some other value; it used to be written as
    // `this.arr[0]`.
    if (root == .property_access and std.mem.eql(u8, root.property_access.object, "this")) {
        for (contract.properties) |p| {
            if (std.mem.eql(u8, p.name, root.property_access.property) and p.type_info == .fixed_array) return;
        }
    }
    try errors.append(allocator, .{
        .message = "index assignment is only supported on FixedArray contract properties; " ++
            "the target here is not a FixedArray property",
        .severity = .@"error",
        .location = a.source_loc,
    });
}

/// Warn on manual checkPreimage() or getStateScript() usage in StatefulSmartContract methods.
fn warnManualPreimageUsage(
    allocator: Allocator,
    method: MethodNode,
    warnings: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    for (method.body) |stmt| {
        try walkStatementsForPreimage(allocator, stmt, method.name, warnings);
    }
}

fn walkStatementsForPreimage(
    allocator: Allocator,
    stmt: Statement,
    method_name: []const u8,
    warnings: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (stmt) {
        .expr_stmt => |expr| try walkExprForPreimage(allocator, expr.expr, method_name, warnings),
        .const_decl => |cd| try walkExprForPreimage(allocator, cd.value, method_name, warnings),
        .let_decl => |ld| {
            if (ld.value) |v| try walkExprForPreimage(allocator, v, method_name, warnings);
        },
        .assign => |a| try walkExprForPreimage(allocator, a.value, method_name, warnings),
        .if_stmt => |if_s| {
            try walkExprForPreimage(allocator, if_s.condition, method_name, warnings);
            for (if_s.then_body) |s| try walkStatementsForPreimage(allocator, s, method_name, warnings);
            if (if_s.else_body) |eb| {
                for (eb) |s| try walkStatementsForPreimage(allocator, s, method_name, warnings);
            }
        },
        .for_stmt => |fs| {
            if (fs.update) |u| try walkStatementsForPreimage(allocator, u.*, method_name, warnings);
            for (fs.body) |s| try walkStatementsForPreimage(allocator, s, method_name, warnings);
        },
        .assert_stmt => |a| try walkExprForPreimage(allocator, a.condition, method_name, warnings),
        .return_stmt => |opt_expr_r| {
            const opt_expr = opt_expr_r.value;
            if (opt_expr) |expr| try walkExprForPreimage(allocator, expr, method_name, warnings);
        },
    }
}

fn walkExprForPreimage(
    allocator: Allocator,
    expr: Expression,
    method_name: []const u8,
    warnings: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    switch (expr) {
        .call => |c| {
            if (std.mem.eql(u8, c.callee, "checkPreimage")) {
                try warnings.append(allocator, .{
                    .message = "StatefulSmartContract auto-injects checkPreimage(); calling it manually will cause a duplicate verification",
                    .severity = .warning,
                });
            }
            for (c.args) |arg| try walkExprForPreimage(allocator, arg, method_name, warnings);
        },
        .method_call => |mc| {
            if (std.mem.eql(u8, mc.method, "checkPreimage")) {
                try warnings.append(allocator, .{
                    .message = "StatefulSmartContract auto-injects checkPreimage(); calling it manually will cause a duplicate verification",
                    .severity = .warning,
                });
            }
            if (std.mem.eql(u8, mc.method, "getStateScript")) {
                try warnings.append(allocator, .{
                    .message = "StatefulSmartContract auto-injects state continuation; calling getStateScript() manually is redundant",
                    .severity = .warning,
                });
            }
            for (mc.args) |arg| try walkExprForPreimage(allocator, arg, method_name, warnings);
        },
        .binary_op => |b| {
            try walkExprForPreimage(allocator, b.left, method_name, warnings);
            try walkExprForPreimage(allocator, b.right, method_name, warnings);
        },
        .unary_op => |u| try walkExprForPreimage(allocator, u.operand, method_name, warnings),
        .ternary => |t| {
            try walkExprForPreimage(allocator, t.condition, method_name, warnings);
            try walkExprForPreimage(allocator, t.then_expr, method_name, warnings);
            try walkExprForPreimage(allocator, t.else_expr, method_name, warnings);
        },
        .index_access => |ia| {
            try walkExprForPreimage(allocator, ia.object, method_name, warnings);
            try walkExprForPreimage(allocator, ia.index, method_name, warnings);
        },
        .increment => |inc| try walkExprForPreimage(allocator, inc.operand, method_name, warnings),
        .decrement => |dec| try walkExprForPreimage(allocator, dec.operand, method_name, warnings),
        .array_literal => |els| for (els) |el| try walkExprForPreimage(allocator, el, method_name, warnings),
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier,
        .property_access,
        => {},
    }
}

// ============================================================================
// #131: locktime soundness — extractLocktime needs an extractSequence guard
// ============================================================================

/// Sentinel maximum nSequence: a tx is FINAL (ignores locktime) at this value.
const SEQUENCE_FINAL: i128 = 0xffffffff;

/// True when `expr` is a direct call to the named intrinsic, e.g. `f(...)`. Bare
/// intrinsic calls are `.call`; a `this.foo()` method call is `.method_call`.
fn isCallToNamed(expr: Expression, name: []const u8) bool {
    return switch (expr) {
        .call => |c| std.mem.eql(u8, c.callee, name),
        else => false,
    };
}

/// True when `expr` reads the transaction locktime. Both the raw intrinsic
/// `extractLocktime(preimage)` and its ergonomic sugar `currentBlockHeight()`
/// (which the ANF pass desugars to `extractLocktime`) count — either read is
/// unsound without a sequence-finality guard.
fn isLocktimeRead(expr: Expression) bool {
    return isCallToNamed(expr, "extractLocktime") or isCallToNamed(expr, "currentBlockHeight");
}

/// True when `expr` is an int/bigint literal EQUAL to the finality sentinel
/// (0xffffffff). The TS reference matches a `bigint_literal`; the Zig frontend
/// lowers small bigints to `literal_int` and only oversize values to
/// `literal_bigint`, so both variants are accepted here.
fn sequenceLiteral(expr: Expression) ?i128 {
    return switch (expr) {
        .literal_int => |v| @as(i128, v),
        .literal_bigint => |str| std.fmt.parseInt(i128, str, 10) catch null,
        else => null,
    };
}

/// True when `expr` is a comparison on `extractSequence(...)` that genuinely
/// EXCLUDES the finality sentinel 0xffffffff, reading the field as the
/// unsigned 32-bit wire value it is (see emitUnsignedBin2Num in stack_lower).
///
/// Accepted:
///   extractSequence(pre) !== 0xffffffff   and the reversed spelling
///   extractSequence(pre) <  N, 0 < N <= 0xffffffff   (reversed: N > ...)
///   extractSequence(pre) <= N, N <  0xffffffff   (reversed: N >= ...)
///
/// Deliberately NOT accepted: `<= 0xffffffff` and `>= 0xffffffff`. nSequence
/// cannot exceed 0xffffffff, so those are true for every transaction including
/// the final one — a tautology that used to silence this warning on a contract
/// with no guard at all (W1 / FinalCountdown).
///
/// Also NOT accepted: `extractSequence(pre) < 0`. Unsigned nSequence is never
/// negative, so that comparison is vacuous.
fn isSequenceFinalityGuard(expr: Expression) bool {
    const b = switch (expr) {
        .binary_op => |bp| bp,
        else => return false,
    };
    switch (b.op) {
        .neq => {
            if (isCallToNamed(b.left, "extractSequence")) {
                if (sequenceLiteral(b.right)) |n| return n == SEQUENCE_FINAL;
            }
            if (isCallToNamed(b.right, "extractSequence")) {
                if (sequenceLiteral(b.left)) |n| return n == SEQUENCE_FINAL;
            }
            return false;
        },
        .lt => {
            if (!isCallToNamed(b.left, "extractSequence")) return false;
            if (sequenceLiteral(b.right)) |n| return n > 0 and n <= SEQUENCE_FINAL;
            return false;
        },
        .lte => {
            if (!isCallToNamed(b.left, "extractSequence")) return false;
            if (sequenceLiteral(b.right)) |n| return n < SEQUENCE_FINAL;
            return false;
        },
        .gt => {
            if (!isCallToNamed(b.right, "extractSequence")) return false;
            if (sequenceLiteral(b.left)) |n| return n > 0 and n <= SEQUENCE_FINAL;
            return false;
        },
        .gte => {
            if (!isCallToNamed(b.right, "extractSequence")) return false;
            if (sequenceLiteral(b.left)) |n| return n < SEQUENCE_FINAL;
            return false;
        },
        else => return false,
    }
}

/// Recursively scan an expression for a locktime read and, when `count_guard`
/// is set, a sequence-finality guard. Guards only count inside `assert`
/// (F7): an assignment of the comparison does not enforce anything.
fn scanExprForLocktime(expr: Expression, reads_locktime: *bool, has_guard: *bool, count_guard: bool) void {
    if (isLocktimeRead(expr)) reads_locktime.* = true;
    if (count_guard and isSequenceFinalityGuard(expr)) has_guard.* = true;
    switch (expr) {
        .call => |c| for (c.args) |arg| scanExprForLocktime(arg, reads_locktime, has_guard, count_guard),
        .method_call => |mc| for (mc.args) |arg| scanExprForLocktime(arg, reads_locktime, has_guard, count_guard),
        .binary_op => |b| {
            const next = if (count_guard and b.op == .or_op) false else count_guard;
            scanExprForLocktime(b.left, reads_locktime, has_guard, next);
            scanExprForLocktime(b.right, reads_locktime, has_guard, next);
        },
        .unary_op => |u| {
            const next = if (u.op == .not) false else count_guard;
            scanExprForLocktime(u.operand, reads_locktime, has_guard, next);
        },
        .ternary => |t| {
            scanExprForLocktime(t.condition, reads_locktime, has_guard, count_guard);
            scanExprForLocktime(t.then_expr, reads_locktime, has_guard, count_guard);
            scanExprForLocktime(t.else_expr, reads_locktime, has_guard, count_guard);
        },
        .index_access => |ia| {
            scanExprForLocktime(ia.object, reads_locktime, has_guard, count_guard);
            scanExprForLocktime(ia.index, reads_locktime, has_guard, count_guard);
        },
        .increment => |inc| scanExprForLocktime(inc.operand, reads_locktime, has_guard, count_guard),
        .decrement => |dec| scanExprForLocktime(dec.operand, reads_locktime, has_guard, count_guard),
        .array_literal => |els| for (els) |el| scanExprForLocktime(el, reads_locktime, has_guard, count_guard),
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier,
        .property_access,
        => {},
    }
}

/// Statement walker feeding `scanExprForLocktime`.
fn scanStmtForLocktime(stmt: Statement, reads_locktime: *bool, has_guard: *bool) void {
    switch (stmt) {
        .expr_stmt => |e| scanExprForLocktime(e.expr, reads_locktime, has_guard, isCallToNamed(e.expr, "assert")),
        .const_decl => |cd| scanExprForLocktime(cd.value, reads_locktime, has_guard, false),
        .let_decl => |ld| {
            if (ld.value) |v| scanExprForLocktime(v, reads_locktime, has_guard, false);
        },
        .assign => |a| scanExprForLocktime(a.value, reads_locktime, has_guard, false),
        .if_stmt => |if_s| {
            scanExprForLocktime(if_s.condition, reads_locktime, has_guard, false);
            for (if_s.then_body) |s| scanStmtForLocktime(s, reads_locktime, has_guard);
            if (if_s.else_body) |eb| {
                for (eb) |s| scanStmtForLocktime(s, reads_locktime, has_guard);
            }
        },
        .for_stmt => |fs| {
            if (fs.update) |u| scanStmtForLocktime(u.*, reads_locktime, has_guard);
            for (fs.body) |s| scanStmtForLocktime(s, reads_locktime, has_guard);
        },
        .assert_stmt => |a| scanExprForLocktime(a.condition, reads_locktime, has_guard, true),
        .return_stmt => |opt_expr_r| {
            const opt_expr = opt_expr_r.value;
            if (opt_expr) |expr| scanExprForLocktime(expr, reads_locktime, has_guard, false);
        },
    }
}

/// #131: warn when `method` (transitively, through the private-helper call
/// graph) reads the tx locktime but never asserts the tx is non-final. A
/// locktime gate is not consensus-enforced unless `extractSequence !== 0xffffffff`
/// is also asserted — otherwise an all-final-sequence spend bypasses it.
/// Advisory (warning) only — no effect on emitted bytecode. The message is
/// allocator-owned (matches sighash_validate's allocPrint'd diagnostics).
fn warnLocktimeWithoutSequenceGuard(
    allocator: Allocator,
    contract: ContractNode,
    method: MethodNode,
    warnings: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var reads_locktime = false;
    var has_sequence_guard = false;

    // N-266: private helpers by name, built once, so the BFS below resolves
    // a callee in O(1) instead of re-scanning contract.methods linearly for
    // every callee of every queued method. That rescan made this function
    // O(methods^2) on a long private-helper chain. Mirrors the Go/Rust tiers'
    // privateMethods map in their warnLocktimeWithoutSequenceGuard.
    var private_methods = std.StringHashMapUnmanaged(MethodNode){};
    defer private_methods.deinit(allocator);
    for (contract.methods) |m| {
        if (!m.is_public) try private_methods.put(allocator, m.name, m);
    }

    var visited = StringSet{};
    defer visited.deinit(allocator);
    try visited.put(allocator, method.name, {});

    var queue: std.ArrayListUnmanaged(MethodNode) = .empty;
    defer queue.deinit(allocator);
    try queue.append(allocator, method);

    var head: usize = 0;
    while (head < queue.items.len) : (head += 1) {
        const current = queue.items[head];
        for (current.body) |stmt| {
            scanStmtForLocktime(stmt, &reads_locktime, &has_sequence_guard);
        }
        // Follow calls into private helpers so a guard (or locktime read)
        // supplied by an inlined helper is seen by the public entry point.
        var calls = StringSet{};
        defer calls.deinit(allocator);
        for (current.body) |stmt| {
            try collectMethodCalls(allocator, stmt, &calls);
        }
        var it = calls.iterator();
        while (it.next()) |entry| {
            const callee = entry.key_ptr.*;
            if (visited.get(callee) != null) continue;
            if (private_methods.get(callee)) |m| {
                try visited.put(allocator, callee, {});
                try queue.append(allocator, m);
            }
        }
    }

    if (reads_locktime and !has_sequence_guard) {
        const msg = try std.fmt.allocPrint(
            allocator,
            "method '{s}' reads extractLocktime but does not assert extractSequence " ++
                "is not 0xffffffff; a locktime gate is not consensus-enforced unless the tx " ++
                "is non-final — add assert(extractSequence(this.txPreimage) !== 0xffffffffn)",
            .{method.name},
        );
        try warnings.append(allocator, .{
            .message = msg,
            .owned_message = true,
            .severity = .warning,
        });
    }
}

// ============================================================================
// Recursion detection
// ============================================================================

const StringSet = std.StringHashMapUnmanaged(void);

/// Build a call graph, report recursion and the N-180 call depth. Returns true
/// iff MAX_CALL_DEPTH was exceeded.
fn checkNoRecursion(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !bool {
    // Build call graph: method_name -> set of called method names
    var call_graph = std.StringHashMapUnmanaged(StringSet){};
    defer {
        var it = call_graph.iterator();
        while (it.next()) |entry| {
            var set = entry.value_ptr.*;
            set.deinit(allocator);
        }
        call_graph.deinit(allocator);
    }

    var method_names = StringSet{};
    defer method_names.deinit(allocator);

    for (contract.methods) |method| {
        try method_names.put(allocator, method.name, {});

        var calls = StringSet{};
        for (method.body) |stmt| {
            try collectMethodCalls(allocator, stmt, &calls);
        }
        try call_graph.put(allocator, method.name, calls);
    }

    // N-180: one iterative pass answers, for every method, whether it reaches
    // a cycle and how deep its call chain is, in O(methods + calls). The old
    // per-method DFS restarted for each method (quadratic on a chain) and
    // recursed once per link.
    var analysis = try analyzeCallGraph(allocator, contract, &call_graph, &method_names);
    defer analysis.deinit(allocator);

    for (contract.methods) |method| {
        if (analysis.reaches_cycle.get(method.name) orelse false) {
            try errors.append(allocator, .{
                .message = "recursion detected: method calls itself directly or indirectly",
                .severity = .@"error",
                .location = method.source_loc,
            });
        }
    }

    // N-180: private methods are inlined at every call site, so the call depth
    // is the inlining depth. Report the first method (declaration order) past it.
    for (contract.methods) |method| {
        if (analysis.reaches_cycle.get(method.name) orelse false) continue;
        if ((analysis.depth.get(method.name) orelse 0) <= input_limits.MAX_CALL_DEPTH) continue;
        try errors.append(allocator, .{
            .message = try std.fmt.allocPrint(allocator, input_limits.CALL_DEPTH_MESSAGE_FMT, .{method.name}),
            .location = method.source_loc,
            .severity = .@"error",
            .owned_message = true,
        });
        return true;
    }
    return false;
}

const CallGraphAnalysis = struct {
    reaches_cycle: std.StringHashMapUnmanaged(bool) = .{},
    depth: std.StringHashMapUnmanaged(usize) = .{},

    fn deinit(self: *CallGraphAnalysis, allocator: Allocator) void {
        self.reaches_cycle.deinit(allocator);
        self.depth.deinit(allocator);
    }
};

/// N-180: for every method, whether it reaches a call cycle, and (when it does
/// not) its call depth: 0 if it calls no contract method, else 1 + the largest
/// call depth among the contract methods it calls. Iterative three-colour DFS
/// with memoisation: O(methods + calls), no recursion. `reaches_cycle` matches
/// what a fresh DFS from each method reports.
fn analyzeCallGraph(
    allocator: Allocator,
    contract: ContractNode,
    call_graph: *std.StringHashMapUnmanaged(StringSet),
    method_names: *StringSet,
) !CallGraphAnalysis {
    const Frame = struct {
        name: []const u8,
        it: ?StringSet.KeyIterator,
        cyc: bool = false,
        depth: usize = 0,
    };
    var out = CallGraphAnalysis{};
    errdefer out.deinit(allocator);
    var on_stack = StringSet{};
    defer on_stack.deinit(allocator);
    var stack: std.ArrayListUnmanaged(Frame) = .empty;
    defer stack.deinit(allocator);

    for (contract.methods) |root| {
        if (out.reaches_cycle.contains(root.name)) continue;
        try on_stack.put(allocator, root.name, {});
        try stack.append(allocator, .{ .name = root.name, .it = if (call_graph.getPtr(root.name)) |c| c.keyIterator() else null });
        while (stack.items.len > 0) {
            const top = &stack.items[stack.items.len - 1];
            const next: ?[]const u8 = if (top.it) |*it| (if (it.next()) |k| k.* else null) else null;
            if (next) |callee| {
                if (method_names.get(callee) == null) continue;
                if (on_stack.contains(callee)) {
                    top.cyc = true;
                } else if (out.reaches_cycle.get(callee)) |cyc| {
                    if (cyc) {
                        top.cyc = true;
                    } else {
                        top.depth = @max(top.depth, 1 + (out.depth.get(callee) orelse 0));
                    }
                } else {
                    try on_stack.put(allocator, callee, {});
                    try stack.append(allocator, .{ .name = callee, .it = if (call_graph.getPtr(callee)) |c| c.keyIterator() else null });
                }
                continue;
            }
            const done = stack.pop().?;
            _ = on_stack.remove(done.name);
            try out.reaches_cycle.put(allocator, done.name, done.cyc);
            try out.depth.put(allocator, done.name, done.depth);
            if (stack.items.len > 0) {
                const parent = &stack.items[stack.items.len - 1];
                if (done.cyc) {
                    parent.cyc = true;
                } else {
                    parent.depth = @max(parent.depth, 1 + done.depth);
                }
            }
        }
    }
    return out;
}

/// Collect method calls from statements.
fn collectMethodCalls(allocator: Allocator, stmt: Statement, calls: *StringSet) !void {
    switch (stmt) {
        .expr_stmt => |expr| try collectMethodCallsInExpr(allocator, expr.expr, calls),
        .const_decl => |cd| try collectMethodCallsInExpr(allocator, cd.value, calls),
        .let_decl => |ld| {
            if (ld.value) |v| try collectMethodCallsInExpr(allocator, v, calls);
        },
        .assign => |a| try collectMethodCallsInExpr(allocator, a.value, calls),
        .if_stmt => |if_s| {
            try collectMethodCallsInExpr(allocator, if_s.condition, calls);
            for (if_s.then_body) |s| try collectMethodCalls(allocator, s, calls);
            if (if_s.else_body) |eb| {
                for (eb) |s| try collectMethodCalls(allocator, s, calls);
            }
        },
        .for_stmt => |fs| {
            if (fs.update) |u| try collectMethodCalls(allocator, u.*, calls);
            for (fs.body) |s| try collectMethodCalls(allocator, s, calls);
        },
        .assert_stmt => |a| try collectMethodCallsInExpr(allocator, a.condition, calls),
        .return_stmt => |opt_expr_r| {
            const opt_expr = opt_expr_r.value;
            if (opt_expr) |expr| try collectMethodCallsInExpr(allocator, expr, calls);
        },
    }
}

fn collectMethodCallsInExpr(allocator: Allocator, expr: Expression, calls: *StringSet) !void {
    switch (expr) {
        .call => |c| {
            // Bare function calls that might be method references
            try calls.put(allocator, c.callee, {});
            for (c.args) |arg| try collectMethodCallsInExpr(allocator, arg, calls);
        },
        .method_call => |mc| {
            // this.methodName() calls; every surface parser names the receiver
            // `this`.
            if (std.mem.eql(u8, mc.object, "this")) {
                try calls.put(allocator, mc.method, {});
            }
            for (mc.args) |arg| try collectMethodCallsInExpr(allocator, arg, calls);
        },
        .binary_op => |b| {
            try collectMethodCallsInExpr(allocator, b.left, calls);
            try collectMethodCallsInExpr(allocator, b.right, calls);
        },
        .unary_op => |u| try collectMethodCallsInExpr(allocator, u.operand, calls),
        .ternary => |t| {
            try collectMethodCallsInExpr(allocator, t.condition, calls);
            try collectMethodCallsInExpr(allocator, t.then_expr, calls);
            try collectMethodCallsInExpr(allocator, t.else_expr, calls);
        },
        .index_access => |ia| {
            try collectMethodCallsInExpr(allocator, ia.object, calls);
            try collectMethodCallsInExpr(allocator, ia.index, calls);
        },
        .increment => |inc| try collectMethodCallsInExpr(allocator, inc.operand, calls),
        .decrement => |dec| try collectMethodCallsInExpr(allocator, dec.operand, calls),
        .array_literal => |els| for (els) |el| try collectMethodCallsInExpr(allocator, el, calls),
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier,
        .property_access,
        => {},
    }
}

// ============================================================================
// F-286: verifyRabinSig's public key must not be chosen by the spender
// ============================================================================

/// The one diagnostic every tier emits for F-286 (user decision R78).
pub const RABIN_PUBKEY_PROVENANCE_MESSAGE =
    "verifyRabinSig public key (4th argument) must be a contract property or a literal; " ++
    "a spender-supplied Rabin modulus lets anyone forge a signature";

/// One method's (or the constructor's) view for the provenance check: its
/// parameters, every value bound to each local name (initialisers and
/// assignments), and the names that are ever ++/-- or are loop counters.
const RabinScope = struct {
    /// N-453: without StatefulContext handles, so a parameter index lines up
    /// with a call site's argument index (`rabinValueArgs`).
    params: []const types.ParamNode,
    /// N-453: every declared parameter, handles included.
    all_params: []const types.ParamNode = &.{},
    /// Name of the private method this scope is, or null for a public method
    /// or the constructor (whose parameters are never trusted).
    private_name: ?[]const u8,
    body: []const Statement,
    loc: ?SourceLocation,
    bindings: std.StringHashMapUnmanaged(std.ArrayListUnmanaged(Expression)) = .empty,
    mutated: StringSet = .empty,
    /// N-205: names declared as locals (a bare property write also lands in
    /// `bindings`, so `bindings` cannot tell a local from a property).
    declared: StringSet = .empty,

    fn isParam(self: *const RabinScope, name: []const u8) ?usize {
        for (self.params, 0..) |p, i| {
            if (std.mem.eql(u8, p.name, name)) return i;
        }
        return null;
    }
};

const RabinCallSite = struct { args: []const Expression, scope: *const RabinScope };

/// N-453: `params` without StatefulContext handles. Typecheck and ANF
/// lowering elide the handle from a method's parameter list and drop a bare
/// handle from a `self.helper(ctx, ...)` call, so a helper may be called with
/// or without it; pairing parameters with arguments by position over the
/// declared lists would then shift every later pair onto the wrong argument.
fn rabinValueParams(a: Allocator, params: []const types.ParamNode) ![]const types.ParamNode {
    var out: std.ArrayListUnmanaged(types.ParamNode) = .empty;
    for (params) |p| {
        if (std.mem.eql(u8, p.type_name, "StatefulContext")) continue;
        try out.append(a, p);
    }
    return out.items;
}

/// N-453: a `self.helper(...)` call's arguments without the bare identifiers
/// naming a StatefulContext handle of the calling scope (see rabinValueParams).
fn rabinValueArgs(a: Allocator, args: []const Expression, scope: *const RabinScope) ![]const Expression {
    var out: std.ArrayListUnmanaged(Expression) = .empty;
    outer: for (args) |arg| {
        if (arg == .identifier) {
            for (scope.all_params) |p| {
                if (std.mem.eql(u8, p.type_name, "StatefulContext") and std.mem.eql(u8, p.name, arg.identifier)) continue :outer;
            }
        }
        try out.append(a, arg);
    }
    return out.items;
}

/// Port of the TS reference `checkRabinPubKeyProvenance` (02-validate.ts).
///
/// `verifyRabinSig(msg, sig, padding, n)` checks `(sig² + padding) mod n ==
/// SHA256(msg) mod n`; a spender who chooses `n` forges any message (`n = 1`,
/// `sig = 0` passes on chain). Trusted values for the 4th argument:
///   - a property read (`this.x`), or a bare identifier naming a property that
///     no parameter or local of the method shadows (Java's bare field);
///   - an integer literal;
///   - a local whose every binding (initialiser and assignments) is trusted;
///   - a parameter of a PRIVATE method that every call site (at least one)
///     binds to a trusted value in the caller (least fixed point).
/// Everything else is refused.
fn checkRabinPubKeyProvenance(
    allocator: Allocator,
    contract: ContractNode,
    errors: *std.ArrayListUnmanaged(CompilerDiagnostic),
) !void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    const scopes = try a.alloc(RabinScope, contract.methods.len + 1);
    scopes[0] = .{ .params = contract.constructor.params, .private_name = null, .body = contract.constructor.body, .loc = null };
    for (contract.methods, 0..) |m, i| {
        scopes[i + 1] = .{ .params = try rabinValueParams(a, m.params), .all_params = m.params, .private_name = if (m.is_public) null else m.name, .body = m.body, .loc = m.source_loc };
    }
    for (scopes) |*sc| try rabinCollectBindings(a, sc, sc.body);

    // Private method name -> per-parameter "proven trusted" flags.
    var trusted = std.StringHashMapUnmanaged([]bool){};
    var sites = std.StringHashMapUnmanaged(std.ArrayListUnmanaged(RabinCallSite)){};
    for (contract.methods) |m| {
        if (m.is_public) continue;
        const flags = try a.alloc(bool, (try rabinValueParams(a, m.params)).len);
        @memset(flags, false);
        try trusted.put(a, m.name, flags);
        try sites.put(a, m.name, .empty);
    }

    const SiteCollector = struct {
        a: Allocator,
        scope: *const RabinScope,
        sites: *std.StringHashMapUnmanaged(std.ArrayListUnmanaged(RabinCallSite)),
        fn visit(self: @This(), expr: Expression, _: ?SourceLocation) !void {
            const hit: ?struct { name: []const u8, args: []const Expression } = switch (expr) {
                .method_call => |mc| if (std.mem.eql(u8, mc.object, "this")) .{ .name = mc.method, .args = try rabinValueArgs(self.a, mc.args, self.scope) } else null,
                .call => |c| .{ .name = c.callee, .args = c.args },
                else => null,
            };
            if (hit) |h| {
                if (self.sites.getPtr(h.name)) |list| try list.append(self.a, .{ .args = h.args, .scope = self.scope });
            }
        }
    };
    for (scopes) |*sc| {
        try rabinWalkStmts(sc.body, sc.loc, SiteCollector{ .a = a, .scope = sc, .sites = &sites });
    }

    // Least fixed point: monotone, so it terminates.
    var changed = true;
    while (changed) {
        changed = false;
        var it = trusted.iterator();
        while (it.next()) |entry| {
            const list = sites.get(entry.key_ptr.*).?;
            if (list.items.len == 0) continue;
            for (entry.value_ptr.*, 0..) |*flag, i| {
                if (flag.*) continue;
                var all = true;
                for (list.items) |site| {
                    if (i >= site.args.len or !(try rabinIsTrusted(a, contract, &trusted, site.args[i], site.scope))) {
                        all = false;
                        break;
                    }
                }
                if (all) {
                    flag.* = true;
                    changed = true;
                }
            }
        }
    }

    const Checker = struct {
        a: Allocator,
        gpa: Allocator,
        contract: ContractNode,
        trusted: *std.StringHashMapUnmanaged([]bool),
        scope: *const RabinScope,
        errs: *std.ArrayListUnmanaged(CompilerDiagnostic),
        fn visit(self: @This(), expr: Expression, loc: ?SourceLocation) !void {
            if (expr != .call) return;
            const c = expr.call;
            if (!std.mem.eql(u8, c.callee, "verifyRabinSig") or c.args.len < 4) return;
            if (try rabinIsTrusted(self.a, self.contract, self.trusted, c.args[3], self.scope)) return;
            // N-464 (user decision R186): anchored at the 4th argument itself;
            // the statement only when the parser recorded no location for it.
            const arg_loc: ?SourceLocation = if (c.arg_locs.len == c.args.len) c.arg_locs[3] else null;
            try self.errs.append(self.gpa, .{
                .message = RABIN_PUBKEY_PROVENANCE_MESSAGE,
                .location = arg_loc orelse loc orelse self.scope.loc,
                .severity = .@"error",
            });
        }
    };
    for (scopes) |*sc| {
        try rabinWalkStmts(sc.body, sc.loc, Checker{ .a = a, .gpa = allocator, .contract = contract, .trusted = &trusted, .scope = sc, .errs = errors });
    }

    // N-205 (a): a MUTABLE property used as the key is state the previous
    // spend chose, so outside the constructor it may only be written with a
    // value `rabinIsTrusted` accepts. KEY properties: those whose value
    // reaches a 4th argument, closed under "is written into a key property".
    var key_props = StringSet{};
    const KeyCollector = struct {
        a: Allocator,
        contract: ContractNode,
        sites: *std.StringHashMapUnmanaged(std.ArrayListUnmanaged(RabinCallSite)),
        scope: *const RabinScope,
        out: *StringSet,
        fn visit(self: @This(), expr: Expression, _: ?SourceLocation) !void {
            if (expr != .call) return;
            const c = expr.call;
            if (!std.mem.eql(u8, c.callee, "verifyRabinSig") or c.args.len < 4) return;
            var visiting = StringSet{};
            try rabinSourcesOf(self.a, self.contract, self.sites, c.args[3], self.scope, self.out, &visiting);
        }
    };
    for (scopes) |*sc| {
        try rabinWalkStmts(sc.body, sc.loc, KeyCollector{ .a = a, .contract = contract, .sites = &sites, .scope = sc, .out = &key_props });
    }

    // Every write to a property outside the constructor (scopes[0]). `value`
    // is null for ++/--, which no value makes trusted.
    var writes: std.ArrayListUnmanaged(RabinPropWrite) = .empty;
    var mutable_props: std.ArrayListUnmanaged([]const u8) = .empty;
    for (contract.properties) |p| {
        if (!p.readonly) try mutable_props.append(a, p.name);
    }
    // F-0075: addOutput values are positional over the EXPANDED state slots
    // (pass 3b turns `arr: FixedArray<T, N>` into N leaves, nested arrays
    // included), so each slot carries the name of the declared property it
    // belongs to. Leaf count mirrors typecheck's collectStateSlots.
    var add_output_slots: std.ArrayListUnmanaged([]const u8) = .empty;
    for (contract.properties) |p| {
        if (p.readonly) continue;
        var leaves: u32 = 1;
        if (p.type_info == .fixed_array and p.fixed_array_length > 0) {
            leaves = p.fixed_array_length;
            if (p.fixed_array_element == .fixed_array and p.fixed_array_nested_length > 0) leaves *= p.fixed_array_nested_length;
            for (p.fixed_array_deeper_lengths) |len| leaves *= len;
        }
        var k: u32 = 0;
        while (k < leaves) : (k += 1) try add_output_slots.append(a, p.name);
    }
    const WriteCollector = struct {
        a: Allocator,
        contract: ContractNode,
        scope: *const RabinScope,
        add_output_slots: []const []const u8,
        writes: *std.ArrayListUnmanaged(RabinPropWrite),
        fn visit(self: @This(), expr: Expression, loc: ?SourceLocation) !void {
            const where = loc orelse self.scope.loc;
            switch (expr) {
                .increment, .decrement => {
                    const operand = if (expr == .increment) expr.increment.operand else expr.decrement.operand;
                    if (rabinWrittenProp(self.contract, self.scope, operand)) |prop| {
                        try self.writes.append(self.a, .{ .prop = prop, .value = null, .scope = self.scope, .loc = where });
                    }
                },
                .method_call => |mc| {
                    if (!std.mem.eql(u8, mc.method, "addOutput") or mc.args.len < 1) return;
                    // addOutput(satoshis, ...values): values are positional
                    // over the expanded mutable state slots in declaration order.
                    // The `.{a, b}` tuple form carries them in one array
                    // literal, as ANF lowering (`lowerAddOutputArgs`) reads it.
                    const values: []const Expression = if (mc.args.len == 2 and mc.args[1] == .array_literal) mc.args[1].array_literal else mc.args[1..];
                    for (values, 0..) |value, i| {
                        if (i < self.add_output_slots.len) {
                            try self.writes.append(self.a, .{ .prop = self.add_output_slots[i], .value = value, .scope = self.scope, .loc = where });
                        }
                    }
                },
                else => {},
            }
        }
    };
    for (scopes[1..]) |*sc| {
        try rabinCollectAssignments(a, contract, sc, sc.body, sc.loc, &writes);
        try rabinWalkStmts(sc.body, sc.loc, WriteCollector{ .a = a, .contract = contract, .scope = sc, .add_output_slots = add_output_slots.items, .writes = &writes });
    }

    var grew = true;
    while (grew) {
        const before = key_props.count();
        for (writes.items) |w| {
            if (key_props.get(w.prop) == null) continue;
            const value = w.value orelse continue;
            if (!(try rabinIsTrusted(a, contract, &trusted, value, w.scope))) continue;
            var visiting = StringSet{};
            try rabinSourcesOf(a, contract, &sites, value, w.scope, &key_props, &visiting);
        }
        grew = key_props.count() != before;
    }

    for (writes.items) |w| {
        if (key_props.get(w.prop) == null) continue;
        var is_mutable = false;
        for (mutable_props.items) |m| {
            if (std.mem.eql(u8, m, w.prop)) is_mutable = true;
        }
        if (!is_mutable) continue;
        if (w.value) |value| {
            if (try rabinIsTrusted(a, contract, &trusted, value, w.scope)) continue;
        }
        try errors.append(allocator, .{
            .message = try rabinKeyWriteMessage(allocator, w.prop),
            .location = w.loc,
            .severity = .@"error",
            .owned_message = true,
        });
    }
}

/// N-205 (a): the diagnostic every tier emits when a mutable key property is
/// written, outside the constructor, with a value the F-286 rule does not
/// trust. Caller owns the returned slice.
pub fn rabinKeyWriteMessage(allocator: Allocator, prop: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, RABIN_KEY_WRITE_FMT, .{prop});
}

/// `{s}` is the property name. Shared with the `--ir` loader
/// (ir/rabin_key_provenance.zig).
pub const RABIN_KEY_WRITE_FMT = "verifyRabinSig public key property '{s}' may only be assigned a contract property or a literal " ++
    "outside the constructor; a spender-supplied Rabin modulus lets anyone forge a signature";

const RabinPropWrite = struct { prop: []const u8, value: ?Expression, scope: *const RabinScope, loc: ?SourceLocation };

/// The property a write target names: `this.x`, or a bare name that is a
/// property and neither a parameter nor a declared local of the method.
fn rabinWrittenProp(contract: ContractNode, scope: *const RabinScope, target: Expression) ?[]const u8 {
    switch (target) {
        .property_access => |pa| return if (std.mem.eql(u8, pa.object, "this")) pa.property else null,
        .identifier => |name| return rabinBarePropName(contract, scope, name),
        else => return null,
    }
}

fn rabinBarePropName(contract: ContractNode, scope: *const RabinScope, name: []const u8) ?[]const u8 {
    if (scope.isParam(name) != null or scope.declared.get(name) != null) return null;
    for (contract.properties) |p| {
        if (std.mem.eql(u8, p.name, name)) return p.name;
    }
    return null;
}

fn rabinCollectAssignments(
    a: Allocator,
    contract: ContractNode,
    scope: *const RabinScope,
    stmts: []const Statement,
    fallback: ?SourceLocation,
    writes: *std.ArrayListUnmanaged(RabinPropWrite),
) !void {
    for (stmts) |stmt| {
        switch (stmt) {
            .assign => |as| {
                if (as.index_target != null) continue;
                const prop: ?[]const u8 = if (as.target_is_property) as.target else rabinBarePropName(contract, scope, as.target);
                if (prop) |p| try writes.append(a, .{ .prop = p, .value = as.value, .scope = scope, .loc = as.source_loc orelse fallback });
            },
            .if_stmt => |i| {
                try rabinCollectAssignments(a, contract, scope, i.then_body, fallback, writes);
                if (i.else_body) |e| try rabinCollectAssignments(a, contract, scope, e, fallback, writes);
            },
            .for_stmt => |f| {
                if (f.update) |u| try rabinCollectAssignments(a, contract, scope, (u)[0..1], f.source_loc orelse fallback, writes);
                try rabinCollectAssignments(a, contract, scope, f.body, fallback, writes);
            },
            else => {},
        }
    }
}

/// The properties a trusted expression's value can come from, through local
/// aliases and private-helper call sites (port of the TS `sourcesOf`).
fn rabinSourcesOf(
    a: Allocator,
    contract: ContractNode,
    sites: *std.StringHashMapUnmanaged(std.ArrayListUnmanaged(RabinCallSite)),
    expr: Expression,
    scope: *const RabinScope,
    out: *StringSet,
    visiting: *StringSet,
) Allocator.Error!void {
    switch (expr) {
        .property_access => |pa| {
            if (std.mem.eql(u8, pa.object, "this")) try out.put(a, pa.property, {});
        },
        .identifier => |name| {
            const param_idx = scope.isParam(name);
            const locals = scope.bindings.get(name);
            if (param_idx == null and locals == null) {
                for (contract.properties) |p| {
                    if (std.mem.eql(u8, p.name, name)) try out.put(a, p.name, {});
                }
                return;
            }
            const key = try std.fmt.allocPrint(a, "{x}\x00{s}", .{ @intFromPtr(scope), name });
            if (visiting.get(key) != null) return;
            try visiting.put(a, key, {});
            if (locals) |list| {
                for (list.items) |v| try rabinSourcesOf(a, contract, sites, v, scope, out, visiting);
            }
            if (param_idx) |idx| {
                const pname = scope.private_name orelse return;
                const list = sites.get(pname) orelse return;
                for (list.items) |site| {
                    if (idx < site.args.len) try rabinSourcesOf(a, contract, sites, site.args[idx], site.scope, out, visiting);
                }
            }
        },
        else => {},
    }
}

fn rabinBind(a: Allocator, scope: *RabinScope, name: []const u8, value: Expression) !void {
    const gop = try scope.bindings.getOrPut(a, name);
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    try gop.value_ptr.append(a, value);
}

fn rabinCollectBindings(a: Allocator, scope: *RabinScope, stmts: []const Statement) !void {
    const Mut = struct {
        a: Allocator,
        scope: *RabinScope,
        fn visit(self: @This(), expr: Expression, _: ?SourceLocation) !void {
            const operand: ?Expression = switch (expr) {
                .increment => |inc| inc.operand,
                .decrement => |dec| dec.operand,
                else => null,
            };
            if (operand) |op| {
                if (op == .identifier) try self.scope.mutated.put(self.a, op.identifier, {});
            }
        }
    };
    for (stmts) |stmt| {
        switch (stmt) {
            .const_decl => |d| {
                try scope.declared.put(a, d.name, {});
                try rabinBind(a, scope, d.name, d.value);
            },
            .let_decl => |d| {
                try scope.declared.put(a, d.name, {});
                // A declaration with no initialiser binds nothing provable.
                if (d.value) |v| try rabinBind(a, scope, d.name, v) else try scope.mutated.put(a, d.name, {});
            },
            .assign => |as| {
                if (!as.target_is_property and as.index_target == null) try rabinBind(a, scope, as.target, as.value);
            },
            .if_stmt => |i| {
                try rabinCollectBindings(a, scope, i.then_body);
                if (i.else_body) |e| try rabinCollectBindings(a, scope, e);
            },
            .for_stmt => |f| {
                // The loop counter is never a trusted modulus.
                try scope.mutated.put(a, f.var_name, {});
                try scope.declared.put(a, f.var_name, {});
                if (f.update) |u| try rabinCollectBindings(a, scope, (u)[0..1]);
                try rabinCollectBindings(a, scope, f.body);
            },
            else => {},
        }
    }
    try rabinWalkStmtsShallow(stmts, Mut{ .a = a, .scope = scope });
}

/// Visit every expression directly in `stmts` (not nested statement bodies),
/// for the ++/-- scan — `rabinCollectBindings` recurses into the bodies itself.
fn rabinWalkStmtsShallow(stmts: []const Statement, ctx: anytype) !void {
    for (stmts) |stmt| {
        switch (stmt) {
            .const_decl => |d| try rabinWalkExpr(d.value, null, ctx),
            .let_decl => |d| if (d.value) |v| try rabinWalkExpr(v, null, ctx),
            .assign => |as| try rabinWalkExpr(as.value, null, ctx),
            .if_stmt => |i| try rabinWalkExpr(i.condition, null, ctx),
            .expr_stmt => |e| try rabinWalkExpr(e.expr, null, ctx),
            .assert_stmt => |as| try rabinWalkExpr(as.condition, null, ctx),
            .return_stmt => |r| if (r.value) |v| try rabinWalkExpr(v, null, ctx),
            .for_stmt => {},
        }
    }
}

fn rabinIsTrusted(
    a: Allocator,
    contract: ContractNode,
    trusted: *std.StringHashMapUnmanaged([]bool),
    expr: Expression,
    scope: *const RabinScope,
) !bool {
    var visiting = StringSet{};
    return rabinIsTrustedInner(a, contract, trusted, expr, scope, &visiting);
}

fn rabinIsTrustedInner(
    a: Allocator,
    contract: ContractNode,
    trusted: *std.StringHashMapUnmanaged([]bool),
    expr: Expression,
    scope: *const RabinScope,
    visiting: *StringSet,
) Allocator.Error!bool {
    switch (expr) {
        .property_access => |pa| return std.mem.eql(u8, pa.object, "this"),
        .literal_int, .literal_bigint => return true,
        .identifier => |name| {
            const param_idx = scope.isParam(name);
            const locals = scope.bindings.get(name);
            if (param_idx == null and locals == null) {
                if (scope.mutated.get(name) != null) return false;
                for (contract.properties) |p| {
                    if (std.mem.eql(u8, p.name, name)) return true;
                }
                return false;
            }
            if (scope.mutated.get(name) != null) return false;
            if (param_idx) |idx| {
                const pname = scope.private_name orelse return false;
                const flags = trusted.get(pname) orelse return false;
                if (idx >= flags.len or !flags[idx]) return false;
            }
            if (locals) |list| {
                if (visiting.get(name) != null) return false;
                try visiting.put(a, name, {});
                defer _ = visiting.remove(name);
                for (list.items) |v| {
                    if (!(try rabinIsTrustedInner(a, contract, trusted, v, scope, visiting))) return false;
                }
            }
            return true;
        },
        else => return false,
    }
}

/// Visit every expression in `stmts` at any depth, including each `for`
/// loop's update statement. `ctx.visit(expr, loc)` gets the nearest enclosing
/// statement's location (or `fallback`).
fn rabinWalkStmts(stmts: []const Statement, fallback: ?SourceLocation, ctx: anytype) !void {
    for (stmts) |stmt| {
        switch (stmt) {
            .const_decl => |d| try rabinWalkExpr(d.value, d.source_loc orelse fallback, ctx),
            .let_decl => |d| if (d.value) |v| try rabinWalkExpr(v, d.source_loc orelse fallback, ctx),
            .assign => |as| try rabinWalkExpr(as.value, as.source_loc orelse fallback, ctx),
            .if_stmt => |i| {
                try rabinWalkExpr(i.condition, i.source_loc orelse fallback, ctx);
                try rabinWalkStmts(i.then_body, fallback, ctx);
                if (i.else_body) |e| try rabinWalkStmts(e, fallback, ctx);
            },
            .for_stmt => |f| {
                if (f.update) |u| try rabinWalkStmts((u)[0..1], f.source_loc orelse fallback, ctx);
                try rabinWalkStmts(f.body, fallback, ctx);
            },
            .expr_stmt => |e| try rabinWalkExpr(e.expr, e.source_loc orelse fallback, ctx),
            .assert_stmt => |as| try rabinWalkExpr(as.condition, as.source_loc orelse fallback, ctx),
            .return_stmt => |r| if (r.value) |v| try rabinWalkExpr(v, fallback, ctx),
        }
    }
}

fn rabinWalkExpr(expr: Expression, loc: ?SourceLocation, ctx: anytype) !void {
    try ctx.visit(expr, loc);
    switch (expr) {
        .call => |c| for (c.args) |arg| try rabinWalkExpr(arg, loc, ctx),
        .method_call => |mc| for (mc.args) |arg| try rabinWalkExpr(arg, loc, ctx),
        .binary_op => |b| {
            try rabinWalkExpr(b.left, loc, ctx);
            try rabinWalkExpr(b.right, loc, ctx);
        },
        .unary_op => |u| try rabinWalkExpr(u.operand, loc, ctx),
        .ternary => |t| {
            try rabinWalkExpr(t.condition, loc, ctx);
            try rabinWalkExpr(t.then_expr, loc, ctx);
            try rabinWalkExpr(t.else_expr, loc, ctx);
        },
        .index_access => |ia| {
            try rabinWalkExpr(ia.object, loc, ctx);
            try rabinWalkExpr(ia.index, loc, ctx);
        },
        .increment => |inc| try rabinWalkExpr(inc.operand, loc, ctx),
        .decrement => |dec| try rabinWalkExpr(dec.operand, loc, ctx),
        .array_literal => |els| for (els) |el| try rabinWalkExpr(el, loc, ctx),
        .literal_int, .literal_bigint, .literal_bool, .literal_bytes, .identifier, .property_access => {},
    }
}

// ============================================================================
// Tests
// ============================================================================

const testing = std.testing;

// -- Test helpers --

fn makeProperty(name: []const u8, type_info: RunarType, readonly: bool) PropertyNode {
    return .{ .name = name, .type_info = type_info, .readonly = readonly };
}

fn makePropertyWithInit(name: []const u8, type_info: RunarType, readonly: bool) PropertyNode {
    return .{ .name = name, .type_info = type_info, .readonly = readonly, .initializer = .{ .literal_int = 0 } };
}

/// `this.<target> = <target>` — a property initialised from the constructor
/// parameter of the same name, which is what every test contract below pairs
/// with `makeParam(target)`.
///
/// This used to build `.value = .{ .literal_int = 0 }`, an AST no frontend
/// parser produces: an assigned LITERAL is not a deploy-time argument, so the
/// property it targets ends up with neither an initializer nor a constructor
/// slot. The NEW-002 bijection check reads exactly this edge, so the fiction
/// became visible as a diagnostic on contracts the tests call valid.
fn makeAssignment(target: []const u8) types.AssignmentNode {
    return .{ .target = target, .value = .{ .identifier = target } };
}

fn makeParam(name: []const u8) types.ParamNode {
    return .{ .name = name, .type_name = "bigint" };
}

fn makeZigParam(name: []const u8) types.ParamNode {
    return .{ .name = name };
}

// -- Property validation tests --

test "valid SmartContract passes validation" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    var body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    try testing.expectEqual(@as(usize, 0), result.errors.len);
    try testing.expectEqual(@as(usize, 0), result.warnings.len);
}

// NEW-012 — `return` in a PUBLIC method.
//
// spec/grammar.md:161 makes public methods void, :162 makes their trailing
// assert the spending condition, and spec/semantics.md gives `return` no
// early-exit meaning at all (4.6 defines only "the value of this method is v";
// 4.7 sequences statements unconditionally).
//
// Lowering it as if it were the tail of an inlined helper produced two broken
// scripts: `return;` left the enclosing arm with no result, so it yielded OP_0
// and the whole script evaluated FALSE — an unspendable UTXO from source that
// compiled clean; `return expr;` made the returned value the branch result and
// hence the script's final truthiness, so any truthy expr spent the contract
// WITHOUT reaching the guarding assert (fail-OPEN).
test "bare return in a public method is rejected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{makeProperty("pk", .pub_key, true)};
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    var then_body = [_]Statement{.{ .return_stmt = .{ .value = null } }};
    var body = [_]Statement{
        .{ .if_stmt = .{ .condition = .{ .literal_bool = true }, .then_body = &then_body } },
        .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const contract = ContractNode{
        .name = "Guard",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var hits: usize = 0;
    for (result.errors) |e| {
        if (std.mem.indexOf(u8, e.message, "must not use `return`") != null) hits += 1;
    }
    try testing.expectEqual(@as(usize, 1), hits);
}

test "valued return in a public method is rejected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{makeProperty("pk", .pub_key, true)};
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    var then_body = [_]Statement{.{ .return_stmt = .{ .value = Expression{ .literal_bool = true } } }};
    var body = [_]Statement{
        .{ .if_stmt = .{ .condition = .{ .literal_bool = true }, .then_body = &then_body } },
        .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const contract = ContractNode{
        .name = "Guard",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var hits: usize = 0;
    for (result.errors) |e| {
        if (std.mem.indexOf(u8, e.message, "must not use `return`") != null) hits += 1;
    }
    try testing.expectEqual(@as(usize, 1), hits);
}

// spec/grammar.md:168 — "Private methods may return a value." The rejection
// must not spill onto the inlined-helper form, which is how ~340 in-repo
// contracts legitimately use `return`.
test "return in a private helper is allowed" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{makeProperty("pk", .pub_key, true)};
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    var helper_body = [_]Statement{.{ .return_stmt = .{ .value = Expression{ .literal_bool = true } } }};
    var public_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "helper", .is_public = false, .params = &.{}, .body = &helper_body },
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &public_body },
    };
    const contract = ContractNode{
        .name = "Guard",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    for (result.errors) |e| {
        try testing.expect(std.mem.indexOf(u8, e.message, "must not use `return`") == null);
    }
}

test "void property type is rejected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("x", .void, true),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    const contract = ContractNode{
        .name = "Bad",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    try testing.expect(result.errors.len >= 1);
    try testing.expectEqualStrings("property type 'void' is not valid", result.errors[0].message);
}

test "SmartContract rejects mutable property" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("counter", .bigint, false),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("counter")};
    const contract = ContractNode{
        .name = "Bad",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found_readonly_error = false;
    for (result.errors) |err| {
        if (std.mem.eql(u8, err.message, "property in SmartContract must be declared readonly")) {
            found_readonly_error = true;
            break;
        }
    }
    try testing.expect(found_readonly_error);
}

test "StatefulSmartContract warns on no mutable properties" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    try testing.expect(result.warnings.len >= 1);
    try testing.expectEqualStrings(
        "StatefulSmartContract has no mutable properties; consider using SmartContract instead",
        result.warnings[0].message,
    );
}

test "StatefulSmartContract rejects explicit txPreimage" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("txPreimage", .sig_hash_preimage, true),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("txPreimage")};
    const contract = ContractNode{
        .name = "Bad",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "txPreimage") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

// -- Constructor validation tests --

test "constructor missing super() call reports error" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var params = [_]types.ParamNode{makeParam("pk")};
    const contract = ContractNode{
        .name = "Bad",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &.{}, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "super()") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "zig constructor without super() passes when properties are assigned" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
    };
    var assignments = [_]types.AssignmentNode{
        .{ .target = "pk", .value = .{ .identifier = "pk" } },
    };
    var params = [_]types.ParamNode{makeZigParam("pk")};
    var body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &.{}, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validateZig(allocator, contract);
    defer freeResult(allocator, result);

    try testing.expectEqual(@as(usize, 0), result.errors.len);
}

test "zig constructor missing property assignment reports error without super() noise" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
        makeProperty("amount", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{
        .{ .target = "pk", .value = .{ .identifier = "pk" } },
    };
    var params = [_]types.ParamNode{ makeZigParam("pk"), makeZigParam("amount") };
    const contract = ContractNode{
        .name = "Bad",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &.{}, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validateZig(allocator, contract);
    defer freeResult(allocator, result);

    var found_assignment_error = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "super()") != null) {
            return error.TestUnexpectedResult;
        }
        if (std.mem.eql(u8, err.message, "property must be assigned in the constructor")) {
            found_assignment_error = true;
        }
    }
    try testing.expect(found_assignment_error);
}

test "constructor missing property assignment reports error" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
        makeProperty("amount", .bigint, true),
    };
    // Only assign pk, not amount
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{ .{ .identifier = "pk" }, .{ .identifier = "amount" } };
    var params = [_]types.ParamNode{ makeParam("pk"), makeParam("amount") };
    const contract = ContractNode{
        .name = "Bad",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "property must be assigned") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "property with initializer does not require constructor assignment" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
        makePropertyWithInit("counter", .bigint, false),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    // Should have no "property must be assigned" errors (counter has initializer)
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "counter") != null and
            std.mem.indexOf(u8, err.message, "assigned") != null)
        {
            return error.TestUnexpectedResult;
        }
    }
}

// -- Method validation tests --

test "public method without assert reports error for SmartContract" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
    };
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "assert()") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "for loop with non-constant bound is rejected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("x", .bigint, true),
    };
    // for (let i = 0; i < <runtime>; i++) {}  — bound_is_const = false marks a
    // runtime/identifier bound that the parser could not resolve to a literal.
    var loop_body = [_]Statement{};
    var body = [_]Statement{
        .{ .for_stmt = .{
            .var_name = "i",
            .init_value = 0,
            .bound = 0,
            .bound_is_const = false,
            .body = &loop_body,
        } },
        .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "run", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "LoopRuntime",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "compile-time constant") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "public method ending with assert_stmt passes" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("pk", .pub_key, true),
    };
    var body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var params = [_]types.ParamNode{makeParam("pk")};
    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "assert()") != null) {
            return error.TestUnexpectedResult;
        }
    }
}

test "StatefulSmartContract public method without assert is OK" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("counter", .bigint, false),
    };
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "increment", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("counter")};
    var super_args = [_]Expression{.{ .identifier = "counter" }};
    var params = [_]types.ParamNode{makeParam("counter")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "assert()") != null) {
            return error.TestUnexpectedResult;
        }
    }
}

// -- Recursion detection tests --

test "direct recursion detected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("x", .bigint, true),
    };

    // Method "foo" calls this.foo() -> direct recursion
    var call_expr = types.MethodCall{ .object = "this", .method = "foo", .args = &.{} };
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .method_call = &call_expr } } }};
    var assert_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "foo", .is_public = false, .params = &.{}, .body = &body },
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &assert_body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "Recursive",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "recursion detected") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "indirect recursion detected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("x", .bigint, true),
    };

    // Method "a" calls this.b(), method "b" calls this.a() -> indirect recursion
    var call_b = types.MethodCall{ .object = "this", .method = "b", .args = &.{} };
    var body_a = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .method_call = &call_b } } }};
    var call_a = types.MethodCall{ .object = "this", .method = "a", .args = &.{} };
    var body_b = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .method_call = &call_a } } }};
    var assert_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "a", .is_public = false, .params = &.{}, .body = &body_a },
        .{ .name = "b", .is_public = false, .params = &.{}, .body = &body_b },
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &assert_body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "Recursive",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var recursion_count: usize = 0;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "recursion detected") != null) {
            recursion_count += 1;
        }
    }
    // Both "a" and "b" should report recursion
    try testing.expect(recursion_count >= 2);
}

test "no recursion in acyclic call graph" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("x", .bigint, true),
    };

    // Method "a" calls this.b(), method "b" does not call anything -> no cycle
    var call_b = types.MethodCall{ .object = "this", .method = "b", .args = &.{} };
    var body_a = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .method_call = &call_b } } }};
    var body_b = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var assert_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "a", .is_public = false, .params = &.{}, .body = &body_a },
        .{ .name = "b", .is_public = false, .params = &.{}, .body = &body_b },
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &assert_body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "NoRecurse",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "recursion") != null) {
            return error.TestUnexpectedResult;
        }
    }
}

// -- Preimage warning tests --

test "StatefulSmartContract warns on manual checkPreimage call" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("counter", .bigint, false),
    };
    var check_call = types.CallExpr{ .callee = "checkPreimage", .args = &.{} };
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .call = &check_call } } }};
    var methods = [_]MethodNode{
        .{ .name = "increment", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("counter")};
    var super_args = [_]Expression{.{ .identifier = "counter" }};
    var params = [_]types.ParamNode{makeParam("counter")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.warnings) |w| {
        if (std.mem.indexOf(u8, w.message, "checkPreimage") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

test "StatefulSmartContract warns on manual getStateScript call" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{
        makeProperty("counter", .bigint, false),
    };
    var mc = types.MethodCall{ .object = "this", .method = "getStateScript", .args = &.{} };
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .method_call = &mc } } }};
    var methods = [_]MethodNode{
        .{ .name = "increment", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("counter")};
    var super_args = [_]Expression{.{ .identifier = "counter" }};
    var params = [_]types.ParamNode{makeParam("counter")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.warnings) |w| {
        if (std.mem.indexOf(u8, w.message, "getStateScript") != null) {
            found = true;
            break;
        }
    }
    try testing.expect(found);
}

// -- Edge cases --

test "empty contract with no properties or methods" {
    const allocator = testing.allocator;
    const contract = ContractNode{
        .name = "Empty",
        .parent_class = .smart_contract,
        .properties = &.{},
        .constructor = .{ .params = &.{}, .super_args = &.{}, .assignments = &.{} },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    // A contract with no methods has no public spending entry point (#126),
    // which is now a validation error — the only one for an otherwise-empty contract.
    try testing.expectEqual(@as(usize, 1), result.errors.len);
    try testing.expect(hasErrorContaining(result, "no public methods"));
    try testing.expectEqual(@as(usize, 0), result.warnings.len);
}

test "endsWithAssert detects assert in both if branches" {
    // if-stmt where both branches end with assert -> OK
    var then_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var else_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    const body = [_]Statement{.{ .if_stmt = .{
        .condition = .{ .literal_bool = true },
        .then_body = &then_body,
        .else_body = &else_body,
    } }};
    try testing.expect(endsWithAssert(&body));
}

test "endsWithAssert rejects if with missing else assert" {
    var then_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    const body = [_]Statement{.{ .if_stmt = .{
        .condition = .{ .literal_bool = true },
        .then_body = &then_body,
        .else_body = null,
    } }};
    try testing.expect(!endsWithAssert(&body));
}

test "endsWithAssert on empty body returns false" {
    try testing.expect(!endsWithAssert(&.{}));
}

// -- #126: contract must have at least one public method --

fn hasErrorContaining(result: ValidationResult, needle: []const u8) bool {
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, needle) != null) return true;
    }
    return false;
}

test "no public methods reports error" {
    const allocator = testing.allocator;
    var props = [_]PropertyNode{makeProperty("x", .bigint, true)};
    var assert_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "helper", .is_public = false, .params = &.{}, .body = &assert_body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "Locked",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);
    try testing.expect(hasErrorContaining(result, "no public methods"));
}

test "contract with no methods at all reports no-public-methods error" {
    const allocator = testing.allocator;
    var props = [_]PropertyNode{makeProperty("x", .bigint, true)};
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "Empty",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &.{},
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);
    try testing.expect(hasErrorContaining(result, "no public methods"));
}

test "contract with a public method does not report no-public-methods error" {
    const allocator = testing.allocator;
    var props = [_]PropertyNode{makeProperty("x", .bigint, true)};
    var assert_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &assert_body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);
    try testing.expect(!hasErrorContaining(result, "no public methods"));
}

// -- #121: non-zero-start and countdown loops are supported (no longer rejected) --

/// Validate a stateless contract with a single public method `m` whose body is
/// the given for-loop followed by a terminal assert. Returns whether any error
/// message contains `needle`.
fn validateLoopHasError(allocator: Allocator, for_stmt: types.ForStmt, needle: []const u8) !bool {
    var props = [_]PropertyNode{makeProperty("x", .bigint, true)};
    var body = [_]Statement{
        .{ .for_stmt = for_stmt },
        .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "m", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "C",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);
    return hasErrorContaining(result, needle);
}

test "for loop with non-zero start is accepted (#121)" {
    // for (let i = 1; i <= 3; i++)
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 1, .bound = 3, .inclusive = true, .body = &.{} };
    try testing.expect(!try validateLoopHasError(testing.allocator, for_stmt, "must start at 0"));
}

test "countdown for loop is accepted (#121)" {
    // for (let i = 3; i > 0; i--)
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 3, .bound = 0, .descending = true, .body = &.{} };
    try testing.expect(!try validateLoopHasError(testing.allocator, for_stmt, "countdown"));
}

test "zero-start counting-up for loop is accepted" {
    // for (let i = 0; i <= 3; i++)
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 0, .bound = 4, .body = &.{} };
    try testing.expect(!try validateLoopHasError(testing.allocator, for_stmt, "must start at 0"));
    try testing.expect(!try validateLoopHasError(testing.allocator, for_stmt, "countdown"));
}

// -- N-012: the expression walkers cover a for-loop's update slot -------------
//
// Proves: the walker behind the asm() gate visits the `update` statement of a
// `for` loop, so an `asm(...)` call planted there in a non-Unsafe contract is
// refused. The AST is hand-built because the for-update rule makes the shape
// unreachable from source today. Zig lowers a `for` header to constants
// (`init_value`, `bound`, `bound_ident`), so the update is the only header slot
// that can hold an expression; init and condition have nothing to walk here.
// Does not prove: that any source program can reach this; only that a future
// loosening of the update rule cannot reopen the asm gate through the walker.
test "N-012: asm() planted in a for-loop update is refused outside UnsafeSmartContract" {
    const allocator = testing.allocator;
    var asm_args = [_]Expression{};
    var asm_call = types.CallExpr{ .callee = "asm", .args = &asm_args };
    const update = Statement{ .expr_stmt = .{ .expr = .{ .call = &asm_call } } };
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 0, .bound = 3, .body = &.{}, .bound_is_const = true, .init_is_const = true, .update = &update };
    try testing.expect(try validateLoopHasError(allocator, for_stmt, "'asm' is only available in contracts extending UnsafeSmartContract"));
}

// -- #131 (H2): extractLocktime without extractSequence guard ----------------

const LOCKTIME_NEEDLE = "does not assert extractSequence";

fn locktimeWarning(result: ValidationResult) ?CompilerDiagnostic {
    for (result.warnings) |w| {
        if (std.mem.indexOf(u8, w.message, LOCKTIME_NEEDLE) != null) return w;
    }
    return null;
}

fn hasLocktimeWarning(result: ValidationResult) bool {
    return locktimeWarning(result) != null;
}

/// Retained for readability at the locktime test call sites: `freeResult` now
/// frees every allocator-owned message via `owned_message`, so the old
/// free-by-substring pass would be a double free.
fn freeLocktimeResult(allocator: Allocator, result: ValidationResult) void {
    freeResult(allocator, result);
}

test "H2: warns when a public method reads extractLocktime without a sequence guard" {
    const allocator = testing.allocator;

    // assert(extractLocktime(this.txPreimage) >= this.deadline)
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(hasLocktimeWarning(result));
    const w = locktimeWarning(result).?;
    try testing.expect(w.severity == .warning);
    try testing.expect(std.mem.indexOf(u8, w.message, "unlock") != null);
    try testing.expect(std.mem.indexOf(u8, w.message, "0xffffffff") != null);
}

test "H2: does NOT warn when the method also asserts extractSequence < final" {
    const allocator = testing.allocator;

    // assert(extractSequence(this.txPreimage) < 0xffffffffn)
    var seq_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var seq_call = types.CallExpr{ .callee = "extractSequence", .args = &seq_args };
    var seq_cmp = types.BinaryOp{ .op = .lt, .left = .{ .call = &seq_call }, .right = .{ .literal_int = 0xffffffff } };
    // assert(extractLocktime(this.txPreimage) >= this.deadline)
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &seq_cmp } } },
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(!hasLocktimeWarning(result));
}

test "H2: does NOT warn for a method that never reads extractLocktime" {
    const allocator = testing.allocator;

    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "increment", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("count")};
    var super_args = [_]Expression{.{ .identifier = "count" }};
    var params = [_]types.ParamNode{makeParam("count")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(!hasLocktimeWarning(result));
}

test "H2: sees a sequence guard supplied transitively through a private helper" {
    const allocator = testing.allocator;

    // private requireNonFinal(): assert(extractSequence(this.txPreimage) < 0xffffffffn)
    var seq_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var seq_call = types.CallExpr{ .callee = "extractSequence", .args = &seq_args };
    var seq_cmp = types.BinaryOp{ .op = .lt, .left = .{ .call = &seq_call }, .right = .{ .literal_int = 0xffffffff } };
    var req_body = [_]Statement{
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &seq_cmp } } },
    };

    // public unlock(): this.requireNonFinal(); assert(extractLocktime(this.txPreimage) >= this.deadline); this.count++
    var req_call = types.MethodCall{ .object = "this", .method = "requireNonFinal", .args = &.{} };
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var unlock_body = [_]Statement{
        .{ .expr_stmt = .{ .expr = .{ .method_call = &req_call } } },
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };

    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &unlock_body },
        .{ .name = "requireNonFinal", .is_public = false, .params = &.{}, .body = &req_body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(!hasLocktimeWarning(result));
}

test "H2: warns when the locktime read is in a private helper but no sequence guard exists" {
    const allocator = testing.allocator;

    // private checkDeadline(): assert(extractLocktime(this.txPreimage) >= this.deadline)
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var check_body = [_]Statement{
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
    };

    // public unlock(): this.checkDeadline(); this.count++
    var check_call = types.MethodCall{ .object = "this", .method = "checkDeadline", .args = &.{} };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var unlock_body = [_]Statement{
        .{ .expr_stmt = .{ .expr = .{ .method_call = &check_call } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };

    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &unlock_body },
        .{ .name = "checkDeadline", .is_public = false, .params = &.{}, .body = &check_body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(hasLocktimeWarning(result));
    const w = locktimeWarning(result).?;
    // The warning names the public entry point, not the helper.
    try testing.expect(std.mem.indexOf(u8, w.message, "unlock") != null);
}

test "H2: assigned comparison still warns" {
    const allocator = testing.allocator;

    var seq_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var seq_call = types.CallExpr{ .callee = "extractSequence", .args = &seq_args };
    var seq_cmp = types.BinaryOp{ .op = .neq, .left = .{ .call = &seq_call }, .right = .{ .literal_int = 0xffffffff } };
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .const_decl = .{ .name = "ok", .value = .{ .binary_op = &seq_cmp } } },
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(hasLocktimeWarning(result));
}

test "H2: vacuous strict bound still warns" {
    const allocator = testing.allocator;

    var seq_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var seq_call = types.CallExpr{ .callee = "extractSequence", .args = &seq_args };
    var seq_cmp = types.BinaryOp{ .op = .lt, .left = .{ .call = &seq_call }, .right = .{ .literal_int = 0 } };
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &seq_cmp } } },
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(hasLocktimeWarning(result));
}

test "H2: negated sequence comparison still warns" {
    const allocator = testing.allocator;

    // assert(!(extractSequence(this.txPreimage) !== 0xffffffffn))
    var seq_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var seq_call = types.CallExpr{ .callee = "extractSequence", .args = &seq_args };
    var seq_cmp = types.BinaryOp{ .op = .neq, .left = .{ .call = &seq_call }, .right = .{ .literal_int = 0xffffffff } };
    var not_u = types.UnaryOp{ .op = .not, .operand = .{ .binary_op = &seq_cmp } };
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    var lt_cmp = types.BinaryOp{
        .op = .gte,
        .left = .{ .call = &lt_call },
        .right = .{ .property_access = .{ .object = "this", .property = "deadline" } },
    };
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .assert_stmt = .{ .condition = .{ .unary_op = &not_u } } },
        .{ .assert_stmt = .{ .condition = .{ .binary_op = &lt_cmp } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{
        makeProperty("count", .bigint, false),
        makeProperty("deadline", .bigint, true),
    };
    var assignments = [_]types.AssignmentNode{ makeAssignment("count"), makeAssignment("deadline") };
    var super_args = [_]Expression{ .{ .identifier = "count" }, .{ .identifier = "deadline" } };
    var params = [_]types.ParamNode{ makeParam("count"), makeParam("deadline") };
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(hasLocktimeWarning(result));
}

// -- F-063: array-literal elements are walked by every validator walker --
//
// `.array_literal` was listed as a LEAF in collectMethodCallsInExpr,
// walkExprForPreimage and scanExprForLocktime, and fell to `else` in
// findOutputIntrinsicInExpr, so a construct written inside `[...]` (the only
// place checkMultiSig's arguments can be written) escaped the rule those
// walkers enforce. Pre-fix the recursion shape segfaulted in stack lowering
// instead of being refused.
//
// Proves: validate() reports each shape exactly as it does the un-nested form.
// Does not prove: CLI exit status or cross-tier parity (conformance/negatives).

test "F-063: recursion through a self-call inside an array literal is detected" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{makeProperty("x", .bigint, true)};
    var self_call = types.MethodCall{ .object = "this", .method = "foo", .args = &.{} };
    const elems = [_]Expression{.{ .method_call = &self_call }};
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .array_literal = &elems } } }};
    var assert_body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "foo", .is_public = false, .params = &.{}, .body = &body },
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &assert_body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("x")};
    var super_args = [_]Expression{.{ .identifier = "x" }};
    var params = [_]types.ParamNode{makeParam("x")};
    const contract = ContractNode{
        .name = "Recursive",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "recursion detected") != null) found = true;
    }
    try testing.expect(found);
}

test "F-063: manual checkPreimage inside an array literal still warns" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{makeProperty("counter", .bigint, false)};
    var check_call = types.CallExpr{ .callee = "checkPreimage", .args = &.{} };
    const elems = [_]Expression{.{ .call = &check_call }};
    var body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .array_literal = &elems } } }};
    var methods = [_]MethodNode{
        .{ .name = "increment", .is_public = true, .params = &.{}, .body = &body },
    };
    var assignments = [_]types.AssignmentNode{makeAssignment("counter")};
    var super_args = [_]Expression{.{ .identifier = "counter" }};
    var params = [_]types.ParamNode{makeParam("counter")};
    const contract = ContractNode{
        .name = "Counter",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.warnings) |w| {
        if (std.mem.indexOf(u8, w.message, "checkPreimage") != null) found = true;
    }
    try testing.expect(found);
}

test "F-063: an extractLocktime read inside an array literal is seen by the locktime check" {
    const allocator = testing.allocator;
    var lt_args = [_]Expression{.{ .property_access = .{ .object = "this", .property = "txPreimage" } }};
    var lt_call = types.CallExpr{ .callee = "extractLocktime", .args = &lt_args };
    const elems = [_]Expression{.{ .call = &lt_call }};
    var inc = types.IncrementExpr{ .operand = .{ .property_access = .{ .object = "this", .property = "count" } }, .prefix = false };
    var body = [_]Statement{
        .{ .expr_stmt = .{ .expr = .{ .array_literal = &elems } } },
        .{ .expr_stmt = .{ .expr = .{ .increment = &inc } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{makeProperty("count", .bigint, false)};
    var assignments = [_]types.AssignmentNode{makeAssignment("count")};
    var super_args = [_]Expression{.{ .identifier = "count" }};
    var params = [_]types.ParamNode{makeParam("count")};
    const contract = ContractNode{
        .name = "TimeLock",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeLocktimeResult(allocator, result);

    try testing.expect(hasLocktimeWarning(result));
}

test "F-063: an output intrinsic inside an array literal in a loop body is rejected" {
    const allocator = testing.allocator;
    var ao_args = [_]Expression{ .{ .literal_int = 1000 }, .{ .property_access = .{ .object = "this", .property = "count" } } };
    var ao_call = types.MethodCall{ .object = "this", .method = "addOutput", .args = &ao_args };
    const elems = [_]Expression{.{ .method_call = &ao_call }};
    var loop_body = [_]Statement{.{ .expr_stmt = .{ .expr = .{ .array_literal = &elems } } }};
    var body = [_]Statement{
        .{ .for_stmt = .{
            .var_name = "i",
            .init_value = 0,
            .bound = 2,
            .bound_is_const = true,
            .body = &loop_body,
        } },
        .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "step", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{makeProperty("count", .bigint, false)};
    var assignments = [_]types.AssignmentNode{makeAssignment("count")};
    var super_args = [_]Expression{.{ .identifier = "count" }};
    var params = [_]types.ParamNode{makeParam("count")};
    const contract = ContractNode{
        .name = "Looper",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var found = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "Output intrinsic 'addOutput'") != null) found = true;
    }
    try testing.expect(found);
}

// N-325: a method / constructor parameter annotated with a type name no tier
// recognises. Every parser lowers it to `.unknown` and records the spelled name
// in `spelled_type`; the validator refuses it, but not the missing-annotation
// case (empty `spelled_type`) and not the explicit `StatefulContext` parameter.
// Proves the validator side only; conformance/negatives/n325-* covers the source
// path through every parser.
test "validate: N-325 parameter with an unknown type name is refused" {
    const allocator = testing.allocator;
    const props = [_]PropertyNode{makeProperty("pk", .pub_key, true)};
    var assignments = [_]types.AssignmentNode{makeAssignment("pk")};
    var super_args = [_]Expression{.{ .identifier = "pk" }};
    var ctor_params = [_]types.ParamNode{
        .{ .name = "pk", .type_info = .unknown, .type_name = "unknown", .spelled_type = "UUU" },
    };
    var mparams = [_]types.ParamNode{
        .{ .name = "c", .type_info = .unknown, .type_name = "unknown", .spelled_type = "TTT" },
        .{ .name = "ctx", .type_info = .unknown, .type_name = "StatefulContext", .spelled_type = "StatefulContext" },
        .{ .name = "bare", .type_info = .unknown },
    };
    var body = [_]Statement{.{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } }};
    var methods = [_]MethodNode{
        .{ .name = "unlock", .is_public = true, .params = &mparams, .body = &body },
    };
    const contract = ContractNode{
        .name = "P2PKH",
        .parent_class = .smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &ctor_params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    const result = try validate(allocator, contract);
    defer freeResult(allocator, result);

    var saw_ctor = false;
    var saw_method = false;
    for (result.errors) |err| {
        if (std.mem.indexOf(u8, err.message, "type 'UUU' of parameter 'pk' in constructor is not a Rúnar type") != null) saw_ctor = true;
        if (std.mem.indexOf(u8, err.message, "type 'TTT' of parameter 'c' in method 'unlock' is not a Rúnar type") != null) saw_method = true;
        try testing.expect(std.mem.indexOf(u8, err.message, "StatefulContext") == null);
    }
    try testing.expect(saw_ctor);
    try testing.expect(saw_method);
}

// -- N-401: the statement walkers cover a for-loop's update slot --------------
//
// Proves: the three statement walkers N-012 left behind -- walkReadonlyWrites,
// collectMethodCalls and findOutputIntrinsic -- each visit the `update`
// statement of a `for` loop. A readonly write or a `this.m()` call planted only
// in the update is seen, and an addOutput planted only in a NESTED loop's
// update is found from the enclosing loop. The AST is hand-built because the
// for-update rule makes these shapes unreachable from source today. Zig lowers
// a `for` header to constants (`init_value`, `bound`, `bound_ident`), so the
// update is the only header slot that can hold a statement; init and condition
// have nothing to walk here.
// Does not prove: that any source program can reach these shapes today.
test "N-401: a readonly write planted only in a for-loop update is refused" {
    const update = Statement{ .assign = .{ .target = "x", .value = .{ .literal_int = 1 }, .target_is_property = true } };
    const for_stmt = types.ForStmt{ .var_name = "i", .init_value = 0, .bound = 3, .body = &.{}, .bound_is_const = true, .init_is_const = true, .update = &update };
    try testing.expect(try validateLoopHasError(testing.allocator, for_stmt, "cannot assign to readonly property 'x'"));
}

test "N-401: collectMethodCalls sees a call planted only in a for-loop update" {
    const allocator = testing.allocator;
    var args = [_]Expression{};
    var call = types.MethodCall{ .object = "this", .method = "m", .args = &args };
    const update = Statement{ .expr_stmt = .{ .expr = .{ .method_call = &call } } };
    const loop = Statement{ .for_stmt = .{ .var_name = "i", .init_value = 0, .bound = 3, .body = &.{}, .bound_is_const = true, .init_is_const = true, .update = &update } };
    var calls = StringSet{};
    defer calls.deinit(allocator);
    try collectMethodCalls(allocator, loop, &calls);
    try testing.expect(calls.contains("m"));
}

test "N-401: findOutputIntrinsic sees an addOutput planted only in a nested for-loop update" {
    const allocator = testing.allocator;
    var ao_args = [_]Expression{ .{ .literal_int = 1000 }, .{ .property_access = .{ .object = "this", .property = "count" } } };
    var ao_call = types.MethodCall{ .object = "this", .method = "addOutput", .args = &ao_args };
    const update = Statement{ .expr_stmt = .{ .expr = .{ .method_call = &ao_call } } };
    var inner_body = [_]Statement{.{ .for_stmt = .{ .var_name = "j", .init_value = 0, .bound = 2, .body = &.{}, .bound_is_const = true, .init_is_const = true, .update = &update } }};
    var body = [_]Statement{
        .{ .for_stmt = .{ .var_name = "i", .init_value = 0, .bound = 2, .body = &inner_body, .bound_is_const = true, .init_is_const = true } },
        .{ .assert_stmt = .{ .condition = .{ .literal_bool = true } } },
    };
    var methods = [_]MethodNode{
        .{ .name = "step", .is_public = true, .params = &.{}, .body = &body },
    };
    const props = [_]PropertyNode{makeProperty("count", .bigint, false)};
    var assignments = [_]types.AssignmentNode{makeAssignment("count")};
    var super_args = [_]Expression{.{ .identifier = "count" }};
    var params = [_]types.ParamNode{makeParam("count")};
    const contract = ContractNode{
        .name = "Looper",
        .parent_class = .stateful_smart_contract,
        .properties = @constCast(&props),
        .constructor = .{ .params = &params, .super_args = &super_args, .assignments = &assignments },
        .methods = &methods,
    };
    var seen: std.ArrayListUnmanaged([]const u8) = .empty;
    defer seen.deinit(allocator);
    const site = try findOutputIntrinsic(allocator, contract, &body, &seen);
    try testing.expect(site != null);
    try testing.expectEqualStrings("addOutput", site.?.intrinsic);
}
