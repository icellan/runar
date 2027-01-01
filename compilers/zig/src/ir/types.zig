//! Runar IR type definitions — the data structures shared between all compilation passes.
//! These mirror the TypeScript types from runar-compiler/src/ir/ exactly.
//!
//! Layer 1: AST (Pass 1 output) — runar-ast.ts
//! Layer 2: ANF IR (Pass 4 output, conformance boundary) — anf-ir.ts
//! Layer 3: Stack IR (Pass 5 output) — stack-ir.ts
//! Layer 4: Artifact (Pass 6 output) — artifact.ts
//! Layer 5: Support types (diagnostics, source locations)

const std = @import("std");

// ============================================================================
// Opcode — canonical definition lives in codegen/opcodes.zig, re-exported here
// ============================================================================

pub const Opcode = @import("../codegen/opcodes.zig").Opcode;
pub const OP_FALSE = Opcode.op_0;
pub const OP_TRUE = Opcode.op_1;

// ============================================================================
// Layer 5: Support Types
// ============================================================================

pub const SourceLocation = struct {
    file: []const u8,
    line: u32,
    column: u32,
};

pub const DiagnosticSeverity = enum { @"error", warning, info };

pub const CompilerDiagnostic = struct {
    message: []const u8,
    location: ?SourceLocation = null,
    severity: DiagnosticSeverity = .@"error",
    /// True when `message` was allocPrint'd and the diagnostic list owns it, so
    /// a `freeResult`-style teardown must free it. Static string literals leave
    /// this false and are never freed. Defaults to false, so every existing
    /// literal-message construction site is unaffected.
    owned_message: bool = false,
};

// ============================================================================
// Layer 1: AST Types (output of Pass 1: Parse) — maps to runar-ast.ts
// ============================================================================

pub const RunarType = enum(u8) {
    bigint, boolean, byte_string, pub_key, sig, addr, sha256, ripemd160,
    sig_hash_type, sig_hash_preimage, rabin_sig, rabin_pub_key, point,
    p256_point, p384_point,
    op_code_type, fixed_array, void, unknown,
    /// The type of a bare `this`, which nothing accepts.
    this_ref,
    /// `T[]`, the type of an array literal: the element's value plus
    /// `array_step` per level. It has no tag name; use `arrayOf` / `elementOf`.
    _,

    const array_step = 32;
    const max_array_depth = 7;

    /// `elem[]`. Past `max_array_depth` levels the type is left as it is.
    pub fn arrayOf(elem: RunarType) RunarType {
        const v = @intFromEnum(elem);
        if (v >= array_step * max_array_depth) return elem;
        return @enumFromInt(v + array_step);
    }

    pub fn elementOf(self: RunarType) ?RunarType {
        const v = @intFromEnum(self);
        return if (v >= array_step) @enumFromInt(v - array_step) else null;
    }
};

pub const PrimitiveTypeName = enum {
    bigint, boolean, byte_string, pub_key, sig, sha256, ripemd160, addr,
    sig_hash_preimage, rabin_sig, rabin_pub_key, point, p256_point, p384_point, void,

    pub fn toTsString(self: PrimitiveTypeName) []const u8 {
        return switch (self) {
            .bigint => "bigint", .boolean => "boolean", .byte_string => "ByteString",
            .pub_key => "PubKey", .sig => "Sig", .sha256 => "Sha256",
            .ripemd160 => "Ripemd160", .addr => "Addr",
            .sig_hash_preimage => "SigHashPreimage", .rabin_sig => "RabinSig",
            .rabin_pub_key => "RabinPubKey", .point => "Point",
            .p256_point => "P256Point", .p384_point => "P384Point", .void => "void",
        };
    }

    pub fn fromTsString(s: []const u8) ?PrimitiveTypeName {
        const map = std.StaticStringMap(PrimitiveTypeName).initComptime(.{
            .{ "bigint", .bigint }, .{ "boolean", .boolean }, .{ "ByteString", .byte_string },
            .{ "PubKey", .pub_key }, .{ "Sig", .sig }, .{ "Sha256", .sha256 },
            .{ "Ripemd160", .ripemd160 }, .{ "Addr", .addr },
            .{ "SigHashPreimage", .sig_hash_preimage }, .{ "RabinSig", .rabin_sig },
            .{ "RabinPubKey", .rabin_pub_key }, .{ "Point", .point },
            .{ "P256Point", .p256_point }, .{ "P384Point", .p384_point }, .{ "void", .void },
        });
        return map.get(s);
    }
};

pub const TypeNode = union(enum) {
    primitive_type: PrimitiveTypeName,
    fixed_array_type: FixedArrayType,
    custom_type: []const u8,
};

pub const FixedArrayType = struct { element: *const TypeNode, length: u32 };

/// Convert a TypeNode to a RunarType. Custom and fixed-array types become .unknown.
pub fn typeNodeToRunarType(tn: TypeNode) RunarType {
    return switch (tn) {
        .primitive_type => |ptn| switch (ptn) {
            .bigint => .bigint,
            .boolean => .boolean,
            .byte_string => .byte_string,
            .pub_key => .pub_key,
            .sig => .sig,
            .sha256 => .sha256,
            .ripemd160 => .ripemd160,
            .addr => .addr,
            .sig_hash_preimage => .sig_hash_preimage,
            .rabin_sig => .rabin_sig,
            .rabin_pub_key => .rabin_pub_key,
            .point => .point,
            .p256_point => .p256_point,
            .p384_point => .p384_point,
            .void => .void,
        },
        .fixed_array_type => .fixed_array,
        .custom_type => .unknown,
    };
}

/// The type name as the author SPELLED it, for diagnostics.
///
/// `typeNodeToRunarType` collapses every unrecognised name to `.unknown`, so a
/// `RunarType` alone cannot tell an author WHICH name was rejected — which is
/// why `validateProperties`'s unsupported-type arm had nothing to say
/// (N-109). Kept next to the lowering so the two stay in step.
pub fn typeNodeName(tn: TypeNode) []const u8 {
    return switch (tn) {
        .primitive_type => |ptn| ptn.toTsString(),
        .fixed_array_type => "FixedArray",
        .custom_type => |name| name,
    };
}

pub const ParentClass = enum {
    smart_contract, stateful_smart_contract, unsafe_smart_contract,

    pub fn toTsString(self: ParentClass) []const u8 {
        return switch (self) {
            .smart_contract => "SmartContract",
            .stateful_smart_contract => "StatefulSmartContract",
            .unsafe_smart_contract => "UnsafeSmartContract",
        };
    }
    pub fn fromTsString(s: []const u8) ?ParentClass {
        if (std.mem.eql(u8, s, "SmartContract")) return .smart_contract;
        if (std.mem.eql(u8, s, "StatefulSmartContract")) return .stateful_smart_contract;
        if (std.mem.eql(u8, s, "UnsafeSmartContract")) return .unsafe_smart_contract;
        return null;
    }
};

pub const ContractNode = struct { name: []const u8, parent_class: ParentClass, properties: []PropertyNode, constructor: ConstructorNode, methods: []MethodNode };

/// Nesting level marker used by `expand_fixed_arrays.zig`. The full chain
/// records every FixedArray level that produced a synthetic scalar leaf,
/// outermost first. Consumed by the assembler (ABI re-grouping) and the SDK
/// (state flatten/regroup).
pub const SyntheticArrayLevel = struct {
    base: []const u8,
    index: u32,
    length: u32,
};

pub const PropertyNode = struct {
    name: []const u8,
    type_info: RunarType,
    readonly: bool,
    initializer: ?Expression = null,
    /// Set by the `.runar.ts` surface parser when a `/** @embedAlways */` (or
    /// `// @embedAlways`) comment directive immediately precedes a readonly
    /// field (issue #109). Opts the field OUT of dead-code elimination: a
    /// readonly field no method references is normally stripped from the
    /// locking script (its load_prop is dead, so no constructor slot is
    /// emitted), silently dropping deploy-time metadata an author intends to
    /// recover from the on-chain script later. When set, ANF lowering forces
    /// the field into the script (a constructor slot) so its bytes survive.
    /// Only meaningful on readonly fields. The other 8 surfaces set it from
    /// their native spelling (N-093; e.g. `runar.EmbedAlways(T)` on
    /// `.runar.zig`) and refuse the comment form at the parse dispatch.
    embed_always: bool = false,
    /// Non-zero when `type_info == .fixed_array` (set by the parser) or when
    /// we want to remember the original outer length for post-expansion.
    fixed_array_length: u32 = 0,
    /// Element type when `type_info == .fixed_array`. .unknown otherwise.
    fixed_array_element: RunarType = .unknown,
    /// Nested element length for `FixedArray<FixedArray<T, M>, N>`. Zero for flat arrays.
    fixed_array_nested_length: u32 = 0,
    /// D12 FE-F1: the leaf type `T` of a nested `FixedArray<FixedArray<T, M>, N>`,
    /// at any depth, so the type checker can type `this.grid[a][b]` as the TS
    /// reference does. `.unknown` for flat arrays.
    fixed_array_leaf: RunarType = .unknown,
    /// F-0210: the lengths of the levels below the second, outermost first
    /// (`{4, 5}` for `FixedArray<FixedArray<FixedArray<FixedArray<T, 5>, 4>, M>, N>`).
    /// Empty for one or two levels. expand_fixed_arrays refuses a property whose
    /// `fixed_array_depth` says it has more levels than are recorded here.
    fixed_array_deeper_lengths: []const u32 = &.{},
    /// F-0034: how many `FixedArray` levels the declared type nests (1 for
    /// `FixedArray<T, N>`, 2 for a grid, and so on, at any depth); 0 when the
    /// property is not a FixedArray. Populated by every surface parser. The
    /// type checker refuses an index-chain write target deeper than this.
    fixed_array_depth: u32 = 0,
    /// The type name as the author spelled it (`typeNodeName` of the parsed
    /// `TypeNode`). Diagnostics only — no pass branches on it. Populated by
    /// every surface parser; empty on synthesized properties (the FixedArray
    /// expansion's scalar leaves) and on `--ir` inputs, which never reach the
    /// validator's unsupported-type arm.
    type_name: []const u8 = "",
    /// The property declaration's source location, at the field NAME token, in
    /// the AST-wide 1-based line / 1-based column convention. Populated by
    /// every surface parser. Null on synthesized properties.
    source_loc: ?SourceLocation = null,
    /// Synthetic-array chain attached by expand_fixed_arrays pass. Populated on
    /// scalar leaves of an expanded FixedArray property. Null on non-expanded
    /// properties. The chain is outermost-first.
    synthetic_array_chain: ?[]const SyntheticArrayLevel = null,
};
pub const ConstructorNode = struct {
    params: []ParamNode,
    super_args: []Expression,
    assignments: []AssignmentNode,
    /// N-481: the location of the source `super(...)` statement, when the
    /// surface has one. ANF lowering stamps the `super` call binding (and the
    /// `load_prop` bindings of its arguments) with it, as the TS reference
    /// does. N-487: a surface with no `super` statement records the
    /// constructor token (.sol) or, for a constructor synthesized from the
    /// property list, the contract declaration's `struct` / `contract`
    /// keyword the TS parsers use (N-490; the column is 1-based here, like
    /// every Zig-tier location).
    super_loc: ?SourceLocation = null,
    /// F-0776: the author wrote this constructor (`.runar.{ts,py,rb,java}`) and
    /// `super(...)` is missing or is not its first statement.
    super_not_first: bool = false,
    /// R-040: the constructor's FULL statement body, in source order, minus
    /// the `super(...)` call (ANF lowering emits that from `super_args`,
    /// because several surfaces have no `super` for the author to write).
    ///
    /// `super_args` + `assignments` alone describe only the two statement
    /// shapes the artifact's constructor slots need. Every other statement an
    /// author writes in a constructor — an `assert` on an argument, a local
    /// declaration — used to be dropped here with no diagnostic, while the
    /// other six tiers lower the whole body (TS: `lowerStatements(
    /// contract.constructor.body, ctorCtx)`), so their constructor ANF
    /// carried statements Zig's did not.
    ///
    /// Populated by the six surfaces with an explicit constructor body
    /// (`.runar.{ts,sol,py,rb,java}` and the `.runar.zig` `init`). Left empty
    /// by the synthesized constructors (`.runar.{go,rs,move}`, and each
    /// surface's `autoGenerateConstructor`), which have no source body at all;
    /// lowering falls back to `assignments` for those.
    body: []const Statement = &.{},
};
pub const MethodNode = struct {
    name: []const u8,
    is_public: bool,
    params: []ParamNode,
    body: []Statement,
    source_loc: ?SourceLocation = null,
    /// BIP-143 sighash type declared via a `/** @sighash <FLAGS> */` directive
    /// on a public method (issue #123), e.g. 0x43 for SINGLE|FORKID. Null = no
    /// directive = the default ALL|FORKID (0x41), byte-identical to the
    /// historically-pinned mode. Drives the auto-injected preimage-type assert,
    /// the OP_PUSH_TX binding flag, the ABI sigHashType, and the SDK-side
    /// preimage construction. The other 8 surfaces set it from their native
    /// spelling (N-093; e.g. `runar.Sighash("SINGLE|FORKID")` on `.runar.zig`).
    sighash_type: ?i32 = null,
    /// Ports #170: true when a `/** @bindingVariant all */` directive on a
    /// public `.runar.ts` method selects the compact non-low-S binding blob
    /// (spendable only when the spending tx has nVersion > 1). False = the
    /// default lowS.
    binding_variant_all: bool = false,
    /// D12 FE-F4: the return type the source declares, when its surface
    /// syntax can spell one and it names a Rúnar type (Ruby cannot; TS may
    /// omit it; an unknown name is refused by the parser). The type checker
    /// enforces it on every `return` and gives it to every call. Null =
    /// inferred from the body by the type checker, with the full environment.
    return_type: ?RunarType = null,
    /// D12 FE-F4: the declared return type as the TS reference names it, when
    /// `RunarType` alone cannot say it (`bigint[]` for `FixedArray<bigint, N>`).
    /// Empty otherwise; diagnostics only.
    return_type_name: []const u8 = "",
};

/// D12 FE-F4: the declared return type a method keeps, or null when the
/// declaration names no usable Rúnar type (an unknown name, refused by the
/// parser's N-331 check, or the `unknown` missing-annotation placeholder).
/// A FixedArray return type is not kept either: a parser that calls this has
/// only the `RunarType`, which for a FixedArray carries no element type. See
/// `declaredReturnTypeNode`.
pub fn declaredReturnType(t: RunarType) ?RunarType {
    return if (t == .unknown or t == .fixed_array) null else t;
}

/// F-0034: the `FixedArray` nesting depth of a declared type (0 when it is
/// not a FixedArray). See `PropertyNode.fixed_array_depth`.
pub fn fixedArrayDepth(tn: TypeNode) u32 {
    var depth: u32 = 0;
    var node = tn;
    while (node == .fixed_array_type) {
        depth += 1;
        node = node.fixed_array_type.element.*;
    }
    return depth;
}

/// F-0210: the innermost element type of a FixedArray type.
pub fn fixedArrayLeaf(tn: TypeNode) RunarType {
    var node = tn;
    while (node == .fixed_array_type) node = node.fixed_array_type.element.*;
    return typeNodeToRunarType(node);
}

/// F-0210: see `PropertyNode.fixed_array_deeper_lengths`. Allocates only for
/// three or more levels. An allocation failure gives an empty list, which
/// expand_fixed_arrays refuses against the recorded depth.
pub fn fixedArrayDeeperLengths(allocator: std.mem.Allocator, tn: TypeNode) []const u32 {
    const depth = fixedArrayDepth(tn);
    if (depth <= 2) return &.{};
    const lengths = allocator.alloc(u32, depth - 2) catch return &.{};
    var node = tn.fixed_array_type.element.fixed_array_type.element.*;
    for (lengths) |*len| {
        len.* = node.fixed_array_type.length;
        node = node.fixed_array_type.element.*;
    }
    return lengths;
}

/// F-0210: the same list for a parser that has no TypeNode (Go, Ruby), built
/// from the element array's own nested length and deeper lengths.
pub fn prependDeeperLength(allocator: std.mem.Allocator, element_nested: u32, element_deeper: []const u32) []const u32 {
    const lengths = allocator.alloc(u32, element_deeper.len + 1) catch return &.{};
    lengths[0] = element_nested;
    @memcpy(lengths[1..], element_deeper);
    return lengths;
}

/// D12 FE-F4: as `declaredReturnType`, for a parser that has the TypeNode, so
/// a FixedArray return type is kept, as `T[]` like the TS reference: the
/// element type is checked against every `return`.
pub fn declaredReturnTypeNode(tn: TypeNode) ?RunarType {
    if (tn == .fixed_array_type) return arrayTypeOfNode(tn);
    return declaredReturnType(typeNodeToRunarType(tn));
}

fn arrayTypeOfNode(tn: TypeNode) RunarType {
    if (tn != .fixed_array_type) return typeNodeToRunarType(tn);
    return RunarType.arrayOf(arrayTypeOfNode(tn.fixed_array_type.element.*));
}

/// D12 FE-F4: the TS reference's name for a FixedArray declared return type
/// (`typeNodeToTType`: the element's name + `[]`, recursively); empty for any
/// other type, whose `RunarType` already names it.
pub fn declaredReturnTypeName(allocator: std.mem.Allocator, tn: TypeNode) []const u8 {
    if (tn != .fixed_array_type) return "";
    const elem = tn.fixed_array_type.element.*;
    const inner = if (elem == .fixed_array_type) declaredReturnTypeName(allocator, elem) else typeNodeName(elem);
    return std.fmt.allocPrint(allocator, "{s}[]", .{inner}) catch "FixedArray";
}
/// `spelled_type` is the annotation as the author spelled it, set ONLY when it did not
/// resolve to a known type (`type_info == .unknown`); empty otherwise, and when there is
/// no annotation. Only a diagnostic reads it: N-325.
pub const ParamNode = struct { name: []const u8, type_info: RunarType = .unknown, type_name: []const u8 = "", spelled_type: []const u8 = "" };

/// The spelled annotation, kept only when it failed to resolve (see `ParamNode.spelled_type`).
pub fn spelledIfUnknown(ti: RunarType, spelled: []const u8) []const u8 {
    return if (ti == .unknown) spelled else "";
}

/// F-0036: whether `p` was written with no type annotation (or the word
/// "unknown"). The validator refuses every such method parameter.
pub fn isUntypedParam(p: ParamNode) bool {
    return p.type_info == .unknown and (p.spelled_type.len == 0 or std.mem.eql(u8, p.spelled_type, "unknown"));
}

/// Whether a method declares `this` as a parameter with no type annotation.
/// The validator then refuses the method with the F-0036 sentence, which the
/// other six tiers report alone: they apply the F-0254 rule only after
/// validation. This tier applies it in the .py and .rb parsers, so those skip
/// it for such a method. Never use this for a constructor: the validator does
/// not check that its parameters are annotated.
pub fn hasUntypedThisParam(params: []const ParamNode) bool {
    for (params) |p| {
        if (std.mem.eql(u8, p.name, "this") and isUntypedParam(p)) return true;
    }
    return false;
}
pub const ANFParam = ParamNode;
pub const AssignmentNode = struct { target: []const u8, value: Expression };

/// F-0034: the one diagnostic every tier emits for a write to a non-lvalue.
pub const INVALID_ASSIGNMENT_TARGET = "Invalid assignment target: only a local variable, a parameter, a contract property or an element of a FixedArray property can be assigned.";

/// F-0254: `this.arr[i]` where `this` is not the surface's receiver spelling.
pub const BARE_THIS_INDEX = "'this' is not the contract receiver in this format, so an element of its property cannot be read or written; use the format's own receiver.";

/// F-0034: whether `target` can be written (`=`, `op=`, `++`, `--`): a local
/// or parameter, a contract property, or an index chain over one of those.
/// `this` on its own is not a value, and a member of anything but the
/// contract (`x.a = v`; every surface parser spells the contract receiver
/// "this") is not a contract property: `Assign` keeps only the member name, so
/// it used to be written as `this.a`.
///
/// This is the SHAPE half of the rule; it carries no types. For an index
/// chain the validator checks that the root is a FixedArray property (N-002)
/// and the type checker (`refuseOverIndexedTarget`) that the chain is no
/// deeper than that property's declared nesting.
pub fn isWritableTarget(target: Expression) bool {
    return switch (target) {
        .identifier => |id| !std.mem.eql(u8, id, "this"),
        .property_access => |pa| std.mem.eql(u8, pa.object, "this"),
        .index_access => |ia| isWritableTarget(ia.object),
        else => false,
    };
}

/// F-0034: record the refusal of an assignment whose target is not writable,
/// located at the statement. This tier's `Assign` node carries a NAME, not an
/// expression, so the surface parsers refuse here; they used to collapse such
/// a target to a local named "unknown", which compiled (dropping the write
/// and the state continuation) whenever a local of that name was in scope and
/// failed in stack lowering, unlocated, otherwise. A write to
/// continuationAmount() keeps its own F-024 sentence.
///
/// The caller drops the statement once this returns, so the refusal MUST be
/// recorded: an allocation failure here is a hard stop, never a statement
/// that vanishes with no error. The surface parsers' statement builders
/// return `?Statement` and cannot carry an error union, hence the panic.
pub fn appendUnwritableTarget(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation, target: Expression) void {
    const msg: []const u8 = switch (target) {
        .call => |c| if (std.mem.eql(u8, c.callee, "continuationAmount")) "continuationAmount() is read-only and cannot be assigned" else INVALID_ASSIGNMENT_TARGET,
        else => INVALID_ASSIGNMENT_TARGET,
    };
    // The AST column is 1-based; diagnostics print 0-based columns (N-078).
    const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
    const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: {s}", .{ file_name, loc.line, col, msg }) catch @panic("out of memory");
    errors.append(allocator, f) catch @panic("out of memory");
}

/// F-0254: record BARE_THIS_INDEX at `loc`; an allocation failure is a hard
/// stop, see `appendUnwritableTarget`.
pub fn appendBareThisIndex(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation) void {
    // The AST column is 1-based; diagnostics print 0-based columns (N-078).
    const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
    const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: {s}", .{ file_name, loc.line, col, BARE_THIS_INDEX }) catch @panic("out of memory");
    errors.append(allocator, f) catch @panic("out of memory");
}

/// F-0171: `name` is a parameter a compiler pass injects into a method and
/// reads back itself. `txPreimage` is one only in a StatefulSmartContract: a
/// stateless contract declares its own. Shared by the validator's write rule
/// and the IR loader's binding-name rule (ir/json.zig).
pub fn isInjectedParamName(name: []const u8, stateful: bool) bool {
    const fixed = [_][]const u8{ "_changePKH", "_changeAmount", "_newAmount", "_serialisedOutputs" };
    for (fixed) |f| {
        if (std.mem.eql(u8, name, f)) return true;
    }
    if (std.mem.eql(u8, name, "txPreimage")) return stateful;
    const prefix = "_prevOutScript_";
    if (!std.mem.startsWith(u8, name, prefix) or name.len == prefix.len) return false;
    for (name[prefix.len..]) |c| {
        if (c < '0' or c > '9') return false;
    }
    return true;
}

/// F-0171: record the refusal of a write to the compiler-injected parameter
/// `name`, located at the statement, in the sentence every tier's validator
/// uses. Used by the `.runar.zig` parser for `ctx.txPreimage = v`, a target
/// this tier's `Assign` node cannot carry. Same must-record contract as
/// `appendUnwritableTarget`.
pub fn appendInjectedParamWrite(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation, name: []const u8) void {
    // The AST column is 1-based; diagnostics print 0-based columns (N-078).
    const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
    const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: cannot assign to compiler-injected parameter '{s}'; it is read-only", .{ file_name, loc.line, col, name }) catch @panic("out of memory");
    errors.append(allocator, f) catch @panic("out of memory");
}

/// F-0035 (the TS reference's `parameterRebindInBlockMessage`). `.runar.py`
/// and `.runar.rb` have no declaration keyword, so a plain `name = expr` whose
/// name is not yet a local of the method declares one. When the name is a
/// parameter and the statement sits in an if branch or a loop body, that
/// declaration is block-local and reads after the block see the caller's
/// argument. The argument is the parameter as written in the source.
pub const PARAMETER_REBIND_IN_BLOCK_FMT = "'{s}' is a method parameter, and this format has no declaration keyword: " ++
    "assigning to it inside an if branch or loop body would declare a new block-local variable " ++
    "and leave the parameter unchanged after the block. " ++
    "Copy the parameter into a local variable before the block and assign to that instead.";

/// F-0035: refuse `name = value` when it would declare a block-local that
/// shadows a parameter of the method. `depth` is the statement-list nesting
/// (1 is the method body itself); the caller has already established that
/// `name` is not a local of the method. The refusal MUST be recorded, so an
/// allocation failure is a hard stop (see `appendUnwritableTarget`).
pub fn refuseParameterRebindInBlock(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation, params: []const ParamNode, depth: u32, name: []const u8, raw_name: []const u8) void {
    if (depth <= 1) return;
    for (params) |p| {
        if (!std.mem.eql(u8, p.name, name)) continue;
        // The AST column is 1-based; diagnostics print 0-based columns (N-078).
        const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
        const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: " ++ PARAMETER_REBIND_IN_BLOCK_FMT, .{ file_name, loc.line, col, raw_name }) catch @panic("out of memory");
        errors.append(allocator, f) catch @panic("out of memory");
        return;
    }
}

/// F-0429 (the TS reference's `danglingRubyMethodDirectiveMessage`). A
/// `.runar.rb` `runar_public` or `params` line that is not followed by the
/// `def` it describes: kept pending across a `prop`, a bare `private` /
/// `public` marker or the end of the class, it made a later helper a public
/// spending path. The argument is `runar_public` or `params`.
pub const DANGLING_RUBY_METHOD_DIRECTIVE_FMT = "'{s}' must be followed directly by the 'def' of the method it describes " ++
    "(only 'runar_public', 'params' or 'runar_sighash' may come between); " ++
    "a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. " ++
    "Move it to the line above the method it describes.";

/// F-0432 (the TS reference's `PY_FROMHEX_STRING_LITERAL`): `.runar.py`
/// `bytes.fromhex(...)` takes exactly one str literal.
pub const PY_FROMHEX_STRING_LITERAL = "expected a string literal in bytes.fromhex()";

/// F-0428 (the TS reference's `loopVariableRebindMessage`). A `.runar.py` /
/// `.runar.rb` `for` loop whose variable already names a parameter or a local
/// of the method: Python and Ruby keep the last iterated value bound after the
/// loop, while Rúnar scopes the loop variable to the unrolled body, so a read
/// after the loop saw the old value. The argument is the loop variable as
/// written in the source.
pub const LOOP_VARIABLE_REBIND_FMT = "for-loop variable '{s}' already names a parameter or local variable of this method, or a property of the contract: " ++
    "Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable " ++
    "to the loop body, so a read after the loop would see the old value. " ++
    "Give the loop variable a name of its own.";

/// F-0428: refuse a `for` loop variable `name` that is already a local of the
/// method (`is_local`) or one of its parameters. `loc` is the loop variable's
/// token. Returns whether it refused. The refusal MUST be recorded, so an
/// allocation failure is a hard stop (see `appendUnwritableTarget`).
pub fn refuseLoopVariableRebind(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation, params: []const ParamNode, is_local: bool, name: []const u8, raw_name: []const u8) bool {
    var hit = is_local;
    if (!hit) {
        for (params) |p| {
            if (std.mem.eql(u8, p.name, name)) {
                hit = true;
                break;
            }
        }
    }
    if (!hit) return false;
    // The AST column is 1-based; diagnostics print 0-based columns (N-078).
    const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
    const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: " ++ LOOP_VARIABLE_REBIND_FMT, .{ file_name, loc.line, col, raw_name }) catch @panic("out of memory");
    errors.append(allocator, f) catch @panic("out of memory");
    return true;
}

/// F-0428 (round 2): one `for` loop variable of a `.runar.py` / `.runar.rb`
/// class: its AST name, its source spelling and its token.
pub const LoopVarRef = struct { name: []const u8, raw: []const u8, loc: SourceLocation };

/// F-0428 (round 2): refuse each loop variable named like a property. A bare
/// name that is not a local reads the property on these surfaces, so a read
/// after the loop would see the property. Called once the class is parsed.
pub fn refuseLoopVarProperties(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loop_vars: []const LoopVarRef, properties: []const PropertyNode) void {
    for (loop_vars) |lv| {
        for (properties) |p| {
            if (!std.mem.eql(u8, p.name, lv.name)) continue;
            // The AST column is 1-based; diagnostics print 0-based columns (N-078).
            const col: u32 = if (lv.loc.column > 0) lv.loc.column - 1 else 0;
            const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: " ++ LOOP_VARIABLE_REBIND_FMT, .{ file_name, lv.loc.line, col, lv.raw }) catch @panic("out of memory");
            errors.append(allocator, f) catch @panic("out of memory");
            break;
        }
    }
}

/// F-0260: a local declaration with no initializer (`let fee: bigint;`, Move
/// `let fee;`, Solidity `int fee;`, Go `var fee runar.Int`, Python
/// `fee: Bigint`) is refused. spec/grammar.md's VariableDeclaration production
/// requires `= Expression`; the text is the TS reference's verbatim.
/// Defaulting the local to 0 instead turned `assert(paid >= fee)` into
/// `paid >= 0`. `raw_name` is the variable name as written in the source.
/// X-0014: `None` used as a value in .runar.py (`fee = None`, `f(None)`,
/// `return None`, `x == None`, a property `= None`) is refused. Rúnar has no
/// null value; mapping `None` to 0 turned `fee = None; assert(paid >= fee)`
/// into `paid >= 0`. The `-> None` return annotation is not a value and stays
/// legal.
pub const py_none_value = "None is not supported: Rúnar has no null value; initialise with an explicit value";

/// F-0427: `as` on a .runar.py import line is refused unless both names mean
/// the same built-in (pyImportAliasRenames). Import lines are otherwise not
/// read, so `from runar import sha256 as hash160` compiled `hash160(x)` to
/// OP_HASH160 while Python calls sha256.
pub const py_import_alias = "import aliases that rename what they import are not supported: Rúnar resolves built-ins by name, so the alias would not mean the imported name; import it without 'as'";

/// False for `require_output_p2pkh as requireOutputP2PKH` (one name in two
/// spellings) and for `bool_cast as bool`, the Python package's name for `bool`.
/// The first letters must agree in case: `Sha256` is a type and `sha256` a hash.
pub fn pyImportAliasRenames(name: []const u8, alias: []const u8) bool {
    if (std.mem.eql(u8, name, "bool_cast") and std.mem.eql(u8, alias, "bool")) return false;
    var i: usize = 0;
    var j: usize = 0;
    var first = true;
    while (true) {
        while (i < name.len and name[i] == '_') i += 1;
        while (j < alias.len and alias[j] == '_') j += 1;
        if (i == name.len or j == alias.len) return i != name.len or j != alias.len;
        if (first and name[i] != alias[j]) return true;
        first = false;
        if (std.ascii.toLower(name[i]) != std.ascii.toLower(alias[j])) return true;
        i += 1;
        j += 1;
    }
}

pub fn refusePyNoneValue(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation) void {
    // The AST column is 1-based; diagnostics print 0-based columns (N-078).
    const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
    const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: " ++ py_none_value, .{ file_name, loc.line, col }) catch @panic("out of memory");
    errors.append(allocator, f) catch @panic("out of memory");
}

pub fn refuseMissingInitializer(allocator: std.mem.Allocator, errors: *std.ArrayListUnmanaged([]const u8), file_name: []const u8, loc: SourceLocation, raw_name: []const u8) void {
    // The AST column is 1-based; diagnostics print 0-based columns (N-078).
    const col: u32 = if (loc.column > 0) loc.column - 1 else 0;
    const f = std.fmt.allocPrint(allocator, "{s}:{d}:{d}: Variable '{s}' must have an initializer", .{ file_name, loc.line, col, raw_name }) catch @panic("out of memory");
    errors.append(allocator, f) catch @panic("out of memory");
}

/// Whether an assignment target expression is rooted at `this.<prop>` —
/// directly, or through an index-access chain (`this.grid[i][j]`). Used by
/// every surface parser to populate `Assign.target_is_property`.
pub fn targetIsProperty(target: Expression) bool {
    var node = target;
    while (node == .index_access) node = node.index_access.object;
    return node == .property_access;
}

pub const Statement = union(enum) { const_decl: ConstDecl, let_decl: LetDecl, assign: Assign, if_stmt: IfStmt, for_stmt: ForStmt, expr_stmt: ExprStmt, assert_stmt: AssertStmt, return_stmt: ReturnStmt };
/// `source_loc` is the `return` keyword (N-467). Only the .runar.ts parser sets
/// it, as the TS reference locates a return statement; elsewhere it is null and
/// the return's bindings keep the enclosing location.
pub const ReturnStmt = struct { value: ?Expression, source_loc: ?SourceLocation = null };
// Mirrors the canonical AST's `ExpressionStatement.sourceLocation`
// (`packages/runar-ir-schema/src/runar-ast.ts`). `source_loc` is populated by
// every frontend parser at the statement's FIRST token, in the AST-wide
// **1-based line / 1-based column** convention — `codegen/emit.zig` performs the
// single 1→0 column conversion when it materialises source-map entries, so no
// parser may subtract here. Without this field, statement-expressions (notably
// `assert(...)` on the ts/go/move/python/java/zig surfaces, which lower to an
// expr_stmt rather than a dedicated assert_stmt) anchored to the enclosing
// method instead of their own line.
pub const ExprStmt = struct { expr: Expression, source_loc: ?SourceLocation = null };
/// `type_name` is the annotation as the author spelled it (empty when none, or when
/// the parser has no single spelled name). Only a diagnostic reads it: N-323.
pub const ConstDecl = struct { name: []const u8, type_info: ?RunarType = null, value: Expression, source_loc: ?SourceLocation = null, type_name: []const u8 = "" };
pub const LetDecl = struct { name: []const u8, type_info: ?RunarType = null, value: ?Expression = null, source_loc: ?SourceLocation = null, type_name: []const u8 = "" };
pub const Assign = struct {
    target: []const u8,
    value: Expression,
    source_loc: ?SourceLocation = null,
    /// True when the assignment target was rooted at `this.<prop>` (directly,
    /// or through an index-access chain such as `this.grid[i][j]`). `target`
    /// alone cannot express this: the parsers strip the `this.` and store a
    /// bare name, so `this.x = v` and a local `x = v` are otherwise
    /// indistinguishable. The validator needs the distinction to reject writes
    /// to `readonly` properties without also rejecting a local that happens to
    /// shadow a property name (see `passes/validate.zig`). Defaults to false —
    /// every parser sets it explicitly via `targetIsProperty`.
    target_is_property: bool = false,
    /// When non-null, the assignment target is `this.<prop>[index]`, and
    /// `target` is the base property name. Populated by the parser when it
    /// sees an index-access LHS; consumed by `expand_fixed_arrays.zig` which
    /// rewrites the statement into a direct-access (literal index) or
    /// dispatch (runtime index) form before ANF lowering. Must be null by
    /// the time ANF lowering runs.
    index_target: ?*IndexAccess = null,
};
pub const IfStmt = struct { condition: Expression, then_body: []Statement, else_body: ?[]Statement = null, source_loc: ?SourceLocation = null };
/// Maximum number of iterations a single loop binding may unroll to.
///
/// The bound already existed on the `--ir` input path in the Go, Python and
/// Ruby tiers but nothing applied it to a loop written in source, in any tier.
/// A source contract could therefore ask for an unroll count no machine can
/// honour, and each tier failed differently — here `@intCast` to the `u32`
/// count is a safety-checked panic in Debug/ReleaseSafe and undefined
/// behaviour in ReleaseFast. CL-BUG-088.
pub const MAX_LOOP_COUNT: i64 = 10_000;

// `descending` records whether the source condition counted down (`>`/`>=`).
// `inclusive` records whether the source comparison was inclusive (`<=`/`>=`).
// Issue #121: the ANF loop node now carries an explicit start value and step
// direction, so countdown and non-zero-start loops are supported. anf-lower
// computes count = |bound - start| (+1 when inclusive), so the C-style parsers
// (TS/Sol/Go/Java) set `descending`/`inclusive` from the raw operator while
// range-based parsers (Rust/Ruby/Python/Zig/Move) are ascending and fold any
// inclusive endpoint into `bound` at parse time (leaving `inclusive = false`).
// `bound_is_const` records whether the loop bound was a genuine integer
// literal. The Zig parsers collapse the bound to a concrete i64 (defaulting to
// 0), so a runtime bound (`i < this.x`) or an identifier bound (`i < N`) would
// otherwise silently become a 0-iteration loop. When false, the validator
// rejects the loop with a compile-time-constant diagnostic (matching the
// reference TS compiler).
//
// F-025: it used to default to `true` "so unrelated construction sites and
// format parsers stay literal-bounded by default" -- and seven of the nine
// format parsers never set it, so on `.sol`/`.go`/`.rs`/`.py`/`.zig`/`.rb`/
// `.java` a runtime bound compiled to a script with the loop body gone. It now
// defaults to `false` (fail-closed): a parser that forgets it gets a refusal,
// not a silently empty loop. Every parser sets it to `true` exactly when it
// recognised a (possibly negated) integer literal and stored it in `bound`.
// `bound_ident` names the bound when it was a bare identifier (a parameter or
// a local). The reference refuses that shape from ANF lowering with a
// different sentence than a `this.<prop>` bound, and validate.zig picks the
// sentence from it. `null` for a literal or any other expression.
/// A pre-digested loop shape: the surface parsers resolve the iterator, its
/// start value, the bound and the direction, so there is no init/condition/
/// update triple here the way the other six tiers carry one.
///
/// `update` is the exception (N-061 / R-065). Every parser used to parse the
/// update clause and throw it away, so nothing downstream could see that the
/// author wrote something the unrolled loop model cannot represent — a
/// non-unit step, a call, or a state write — and it was silently coerced to a
/// unit step. The parsers that have an update clause now record it verbatim so
/// `passes/validate.zig` can reject what it cannot represent. `null` means the
/// surface syntax carries no update clause at all (`for i in 0..N`,
/// `range(N)`, a bare `while (c)`), which is always representable.
/// `init_is_const` is the START's counterpart to `bound_is_const` (N-137).
/// N-026: it defaults to `false` (fail closed), like `bound_is_const`: a
/// constructor that never decided whether the start is a literal gets the
/// refusal, not a silent `0`. A parser whose surface has no start expression
/// (a bare `while`, `loop`) sets it `true` explicitly with `init_value = 0`,
/// which is the literal the reference supplies there.
/// The unrolled loop model synthesises iteration k as `start + k*step`, so a
/// start that is not a compile-time literal cannot be represented. The bound
/// had a flag; the start did not, and every surface parser's initializer
/// branch fell through to "parse the expression and throw it away", leaving
/// `init_value` at its `0` default. A contract written `for (let i = start; …)`
/// therefore compiled — in this tier alone — to byte-identical output to
/// `for (let i = 0n; …)`, committing to a sum the source never computes. The
/// other six tiers refuse the shape; `validate.zig` now does too.
/// R-065: `header_requires_update` distinguishes a C-style three-part header
/// (`for i := 0; i < N; i++`), whose post clause is a slot the source either
/// filled or left empty, from a surface whose step is implied by the syntax
/// itself (`for i in 0..N`, `range(N)`, `while (c) : (i += 1)`). Both arrive
/// with `update == null` when there is no update statement, and validate.zig's
/// R-065 rule must refuse the first and accept the second — which it could not
/// do while the AST conflated them. Only the C-style parsers set it; every
/// other parser gets the `false` default and is unaffected.
/// W4: `cond_tests_iter` records whether the source condition's LEFT-hand side
/// was the iterator itself. This tier collapses the condition to `bound` +
/// `descending` + `inclusive` and threw the left-hand side away, exactly as the
/// other six tiers' `extractLoopShape` ignores it — so `for (let i = 0n;
/// i + 1n < 2n; i++)` unrolled TWICE (count = 2 - 0) for a source loop that
/// runs ONCE, executing an `else` arm the source can never reach. Only the
/// C-style header parsers (TS/Sol/Go/Java) can express a condition that tests
/// anything but the iterator; the range-based surfaces (`for i in 0..N`,
/// `range(N)`, `while (c) : (i += 1)`) test it by construction and keep the
/// `true` default.
/// N-008: `cond_lhs_name` is the identifier the condition's left-hand side
/// names, when it is one. Only the `.runar.zig` while parser sets it: there
/// `var_name` becomes the reference's `__while_no_init` placeholder when no
/// adjacent declaration folds in, and the reference's update rule still lets
/// the update advance the variable the condition tests.
/// `cond_op` (F-0257): the operator of a C-style header's condition, set by the
/// .runar.ts / .sol / .go / .java parsers. `descending` / `inclusive` are derived
/// from it, so an operator that is not `<`, `<=`, `>` or `>=` (`i == 0`, `i != 3`)
/// used to read as an ascending exclusive loop and unroll zero times; the
/// validator refuses it. Null on every other surface (and for synthesized loops),
/// which keeps the old behaviour there.
/// `bound_oversize` (F-0638): set by the .runar.ts / .sol / .go parsers when
/// the bound is an integer literal too wide for an i64 (`bound_is_const` stays
/// false, since this tier's `bound` is an i64): the refusal the validator
/// prints instead of the compile-time-constant sentence, naming the loop
/// count or the endpoint's range.
/// `var_declared_const` (F-0387): the header declares the iterator with
/// `const`. Set by the .runar.ts parser only; const_reassign.zig reads it.
/// `var_type` / `var_type_name`: the declared type of the loop variable (F-0717),
/// which the type checker compares with the integer start.
pub const ForStmt = struct { var_name: []const u8, var_type: ?RunarType = null, var_type_name: []const u8 = "", init_value: i64, bound: i64, body: []Statement, descending: bool = false, inclusive: bool = false, bound_is_const: bool = false, bound_ident: ?[]const u8 = null, init_is_const: bool = false, cond_tests_iter: bool = true, update: ?*const Statement = null, header_requires_update: bool = false, cond_lhs_name: ?[]const u8 = null, source_loc: ?SourceLocation = null, cond_op: ?BinOperator = null, bound_oversize: ?[]const u8 = null, var_declared_const: bool = false };
pub const AssertStmt = struct { condition: Expression, message: ?[]const u8 = null, source_loc: ?SourceLocation = null };

pub const Expression = union(enum) {
    literal_int: i64, literal_bool: bool, literal_bytes: BytesLiteral, identifier: []const u8,
    /// Oversize decimal integer literal — produced by frontend parsers when the
    /// source text is a base-10 integer that overflows `i64`. The payload is the
    /// raw decimal text (optionally leading `-`, no `n` suffix, no underscores)
    /// so the value survives the AST → ANF → IR JSON → codegen pipeline without
    /// any width loss. Small values continue to use `literal_int`; this variant
    /// is reserved for the cases (e.g. the 256-bit secp256k1 group order) where
    /// `i64` truncation would silently corrupt the script bytes.
    literal_bigint: []const u8,
    property_access: PropertyAccess, binary_op: *BinaryOp, unary_op: *UnaryOp,
    call: *CallExpr, method_call: *MethodCall, ternary: *Ternary, index_access: *IndexAccess,
    increment: *IncrementExpr, decrement: *DecrementExpr, array_literal: []const Expression,
};
/// A ByteString literal. `location` is the literal's opening quote (N-432);
/// only the .runar.ts parser sets it, as the TS reference does, so elsewhere
/// it is null and the hex diagnostics print no location.
pub const BytesLiteral = struct { value: []const u8, location: ?SourceLocation = null };
pub const PropertyAccess = struct { object: []const u8, property: []const u8 };
/// `left_loc` / `right_loc` are the first tokens of the two operands (N-463).
/// Every surface parser sets them for operator-syntax nodes (N-492), as the
/// TS reference locates its operands; nodes a parser synthesizes carry null
/// and an operand type error on them prints no location. `loc` is where the
/// whole node starts, a leading `(` included; only `==` / `!=` nodes carry it
/// (N-505), for the `===` / `!==` type error.
///
/// `operand_type` (D12 FE-F1): the operand family the TYPE CHECKER resolved
/// for an operator whose lowering depends on it (`+`, `===`, `!==`, `& | ^`).
/// Written by typecheck (and by expand_fixed_arrays for the nodes it
/// synthesises); ANF lowering reads it and refuses a node that carries none.
/// Never set by a parser.
pub const BinaryOp = struct { op: BinOperator, left: Expression, right: Expression, left_loc: ?SourceLocation = null, right_loc: ?SourceLocation = null, loc: ?SourceLocation = null, operand_type: ?OperandType = null };
/// D12 FE-F1: the lowering family of a typed operator's operands.
pub const OperandType = enum { bytes, numeric };
/// `location` is the operator token (N-472); every surface parser sets it for
/// operator-syntax unaries (N-492), as the TS reference locates a unary node
/// there. Synthesized unaries (Java `.negate()` / `.not()`) carry null.
/// `operand_type`: as on `BinaryOp`, for `~` only (D12 FE-F1).
pub const UnaryOp = struct { op: UnaryOperator, operand: Expression, location: ?SourceLocation = null, operand_type: ?OperandType = null };
pub const CallExpr = struct {
    callee: []const u8,
    args: []Expression,
    /// Captured generic type argument for the expression-form
    /// `asm<T>({...})` compiler intrinsic. One of "bigint", "boolean", or
    /// "ByteString" when present; empty for the statement form and every
    /// non-asm call.
    asm_return_type: []const u8 = "",
    /// First token of each argument (N-463); .runar.ts parser only, empty
    /// elsewhere. See `BinaryOp.left_loc`.
    arg_locs: []const ?SourceLocation = &.{},
};
/// `arg_locs`: as on `CallExpr` (N-463).
pub const MethodCall = struct { object: []const u8, method: []const u8, args: []Expression, arg_locs: []const ?SourceLocation = &.{} };
/// `location` is the ternary's first token (N-463); .runar.ts parser only.
pub const Ternary = struct { condition: Expression, then_expr: Expression, else_expr: Expression, location: ?SourceLocation = null };
pub const IndexAccess = struct { object: Expression, index: Expression };
pub const IncrementExpr = struct { operand: Expression, prefix: bool };
pub const DecrementExpr = struct { operand: Expression, prefix: bool };

pub const BinOperator = enum {
    add, sub, mul, div, mod, eq, neq, lt, gt, lte, gte,
    and_op, or_op, bitand, bitor, bitxor, lshift, rshift,

    pub fn toTsString(self: BinOperator) []const u8 {
        return switch (self) {
            .add => "+", .sub => "-", .mul => "*", .div => "/", .mod => "%",
            .eq => "===", .neq => "!==", .lt => "<", .lte => "<=", .gt => ">", .gte => ">=",
            .and_op => "&&", .or_op => "||", .bitand => "&", .bitor => "|", .bitxor => "^",
            .lshift => "<<", .rshift => ">>",
        };
    }
    pub fn fromTsString(s: []const u8) ?BinOperator {
        const map = std.StaticStringMap(BinOperator).initComptime(.{
            .{ "+", .add }, .{ "-", .sub }, .{ "*", .mul }, .{ "/", .div }, .{ "%", .mod },
            .{ "===", .eq }, .{ "!==", .neq }, .{ "<", .lt }, .{ "<=", .lte },
            .{ ">", .gt }, .{ ">=", .gte }, .{ "&&", .and_op }, .{ "||", .or_op },
            .{ "&", .bitand }, .{ "|", .bitor }, .{ "^", .bitxor },
            .{ "<<", .lshift }, .{ ">>", .rshift },
        });
        return map.get(s);
    }
};

pub const UnaryOperator = enum {
    negate, not, bitnot,
    pub fn toTsString(self: UnaryOperator) []const u8 {
        return switch (self) { .not => "!", .negate => "-", .bitnot => "~" };
    }
    pub fn fromTsString(s: []const u8) ?UnaryOperator {
        if (std.mem.eql(u8, s, "!")) return .not;
        if (std.mem.eql(u8, s, "-")) return .negate;
        if (std.mem.eql(u8, s, "~")) return .bitnot;
        return null;
    }
};

// ============================================================================
// Layer 2: ANF IR Types (output of Pass 4: ANF Lower) — maps to anf-ir.ts
// ============================================================================

pub const ANFProgram = struct {
    /// F-038: wire data (`parentClass`), so `--emit-ir` -> `compile-ir` keeps
    /// the artifact's parentClass. Null only for IR that does not carry it; the
    /// artifact then omits the field instead of inventing "SmartContract".
    contract_name: []const u8, parent_class: ?ParentClass = null,
    properties: []ANFProperty, constructor: ANFConstructor = .{ .params = &.{}, .assertions = &.{} },
    methods: []ANFMethod,
    pub fn deinit(self: *const ANFProgram, allocator: std.mem.Allocator) void {
        for (self.methods) |method| {
            if (method.bindings.len > 0) freeBindings(allocator, method.bindings);
            if (method.body.len > 0 and method.body.ptr != method.bindings.ptr) freeBindings(allocator, method.body);
        }
        if (self.methods.len > 0) allocator.free(self.methods);
        if (self.properties.len > 0) allocator.free(self.properties);
    }
};
pub const ANFProperty = struct {
    name: []const u8,
    type_name: []const u8 = "",
    type_info: RunarType = .unknown,
    readonly: bool,
    initial_value: ?ConstValue = null,
    /// Synthetic-array chain, threaded through from the AST PropertyNode. Non-null
    /// only on expanded FixedArray leaves. Consumed by the ABI re-grouper.
    synthetic_array_chain: ?[]const SyntheticArrayLevel = null,
};
pub const ANFConstructor = struct { params: []ParamNode, assertions: []ANFBinding };
pub const ANFMethod = struct {
    name: []const u8,
    is_public: bool,
    params: []ParamNode = &.{},
    bindings: []ANFBinding = &.{},
    body: []ANFBinding = &.{},
    /// Non-default BIP-143 sighash mode a `@sighash` directive declared for
    /// this (public) method (issue #123), e.g. 0x43 for SINGLE|FORKID. Null =
    /// default ALL|FORKID (0x41). F-065 / F-088: wire data (`sigHashType`,
    /// omitted for the default), so `--emit-ir` -> `compile-ir` keeps it; the
    /// codegen-relevant flag rides on each check_preimage node's sighash_flag.
    /// The artifact assembler copies it to ABIMethod.sighash_type so the SDK
    /// builds a matching preimage.
    sighash_type: ?i32 = null,
};
pub const ANFBinding = struct { name: []const u8, value: ANFValue, source_loc: ?SourceLocation = null };

pub const ConstValue = union(enum) {
    boolean: bool,
    integer: i128,
    /// Arbitrary-precision integer carried as its canonical decimal text
    /// (optionally leading `-`, no `n` suffix, no underscores). Used for
    /// literals that overflow `i128` — primarily 256-bit constants such as
    /// the secp256k1 group order in the schnorr-zkp fixture. Values that
    /// fit `i128` MUST be stored in the `integer` variant so the existing
    /// constant-fold / ec-optimizer / cross-tier JSON paths remain
    /// byte-identical for ordinary inputs; `big_integer` is reserved
    /// exclusively for the overflow case.
    big_integer: []const u8,
    string: []const u8,
    pub fn eql(self: ConstValue, other: ConstValue) bool {
        return switch (self) {
            .boolean => |b| switch (other) { .boolean => |ob| b == ob, else => false },
            .integer => |i| switch (other) { .integer => |oi| i == oi, else => false },
            .big_integer => |s| switch (other) { .big_integer => |os| std.mem.eql(u8, s, os), else => false },
            .string => |s| switch (other) { .string => |os| std.mem.eql(u8, s, os), else => false },
        };
    }
};

// Canonical ANFValue union — every variant here mirrors the TypeScript
// reference compiler's ANF IR (packages/runar-compiler/src/ir/anf-ir.ts)
// one-to-one. Producers: ir/json.zig (fuzzer/differential input) and
// passes/anf_lower.zig (Zig-native frontend). Consumers: passes/stack_lower
// dispatch, passes/dce, codegen/emit, passes/ec_optimizer.
//
// The types.ANFBinaryOp / ANFIfExpr / ANFForLoop / ANFBuiltinCall /
// ANFLegacyAssert / PropertyWrite structs that used to back a second
// "legacy" variant family are retained below purely as internal lowering
// helpers for stack_lower (it adapts the canonical variants into these
// shapes to share one implementation with previous code paths). They are
// NOT reachable through ANFValue itself.
pub const ANFValue = union(enum) {
    load_param: LoadParam,
    load_prop: LoadProp,
    load_const: LoadConst,
    bin_op: BinOp,
    unary_op: ANFUnaryOp,
    call: ANFCall,
    method_call: ANFMethodCall,
    @"if": *ANFIf,
    loop: *ANFLoop,
    assert: ANFAssert,
    update_prop: UpdateProp,
    get_state_script: void,
    check_preimage: CheckPreimage,
    deserialize_state: DeserializeState,
    add_output: ANFAddOutput,
    add_raw_output: ANFAddRawOutput,
    add_data_output: ANFAddDataOutput,
    array_literal: ANFArrayLiteral,
    /// Opaque opcode-byte span emitted verbatim by the asm({...}) intrinsic.
    /// Bytes are an even-length hex string of raw Bitcoin Script opcode bytes
    /// with declared stack effect (in_arity / out_arity). Treated as a hard
    /// peephole barrier and never folded or DCE'd.
    raw_script: ANFRawScript,
};

// -- TypeScript-matching value structs (used by stack_lower.zig) --
pub const LoadParam = struct { name: []const u8 };
pub const LoadProp = struct {
    name: []const u8,
    /// Issue #109 (@embedAlways): when true, dead-binding DCE must NOT remove
    /// this load_prop even though nothing references it, so the readonly field
    /// it loads survives into the deployed locking script (a constructor slot).
    /// The TypeScript reference relies on a single-pass DCE + a `@ref` alias to
    /// keep the load_prop alive; the Zig `ec_optimizer` runs a fixpoint DCE that
    /// would strip such an unreferenced alias chain, so the Zig tier marks the
    /// injected load_prop directly and teaches `dce.hasSideEffect` to honour it.
    /// The observable output (constructor slot + OP_NIP cleanup) is byte-identical
    /// to the TS reference. In-memory only — never serialized into the ANF JSON,
    /// so existing (default false) load_props stay byte-identical cross-tier.
    preserve: bool = false,
};
pub const LoadConst = struct { value: ConstValue };
pub const BinOp = struct { op: []const u8, left: []const u8, right: []const u8, result_type: ?[]const u8 = null };
pub const ANFUnaryOp = struct { op: []const u8, operand: []const u8, result_type: ?[]const u8 = null };
pub const ANFCall = struct { func: []const u8, args: []const []const u8 };
pub const ANFMethodCall = struct { object: []const u8, method: []const u8, args: []const []const u8 };
/// `results`: ordered named result slots both arms leave (`results[0]`
/// deepest). Entries name a branch-merged local or an arm-written contract
/// property; stack lowering tells the two apart from the contract's property
/// list, so the wire format stays a plain array of strings. Empty when the
/// `if` carries at most one result — see the TypeScript reference in
/// packages/runar-compiler/src/ir/anf-ir.ts for the full contract.
pub const ANFIf = struct { cond: []const u8, then: []ANFBinding, @"else": []ANFBinding, results: []const []const u8 = &.{} };
// Iterator start value and step direction (issue #121). The loop is unrolled
// `count` times; on iteration `i` (0-based) the iterator variable holds
// `start + i * step`. Zero-start counting-up loops carry `start = 0`, `step = 1`,
// reproducing the historical `i = 0..count-1` lowering byte-for-byte. Countdown
// loops carry `step = -1`.
pub const ANFLoop = struct { count: u32, body: []ANFBinding, iter_var: []const u8, start: i64 = 0, step: i8 = 1 };
pub const ANFAssert = struct {
    value: []const u8,
    /// Optional marker: `true` only on the auto-injected
    /// `hash256(continuationOutputs) === extractOutputHash(txPreimage)`
    /// assert emitted by the StatefulSmartContract lowering. Off-chain
    /// SDK interpreters use this to skip the equality check without
    /// resorting to structural / taint heuristics that misfire on
    /// developer covenant asserts whose IR shape is identical.
    is_auto_injected_state_check: bool = false,
};
pub const UpdateProp = struct { name: []const u8, value: []const u8 };
pub const CheckPreimage = struct {
    preimage: []const u8,
    /// Issue #123: the BIP-143 sighash flag the on-chain OP_PUSH_TX binding
    /// appends to the derived signature (so the node re-derives the tx sighash
    /// under this flag). 0 = default ALL|FORKID (0x41), byte-identical to the
    /// pinned cross-tier binding blob. Only set for a method that declares a
    /// non-default @sighash mode, keeping golden ANF unchanged for every
    /// existing contract.
    sighash_flag: i32 = 0,
    /// Ports #170: true for `bindingVariant: "all"` (the compact non-low-S
    /// blob, nVersion > 1 only). False = default lowS; emitted only when true,
    /// keeping golden ANF unchanged.
    binding_variant_all: bool = false,
};
pub const DeserializeState = struct { preimage: []const u8 };
pub const ANFAddOutput = struct { satoshis: []const u8, state_values: []const []const u8 = &.{}, preimage: []const u8 = "", state_refs: []const []const u8 = &.{} };
pub const ANFAddRawOutput = struct { satoshis: []const u8, script_bytes: []const u8 = "" };
/// AddDataOutput — an extra transaction output that is NOT a state
/// continuation. Wire shape is identical to `add_raw_output`. Distinguished
/// only at continuation-hash composition time: add_data_output refs are
/// concatenated AFTER all add_output (state) refs and BEFORE the change
/// output.
pub const ANFAddDataOutput = struct { satoshis: []const u8, script_bytes: []const u8 = "" };
pub const ANFArrayLiteral = struct { elements: []const []const u8 };
/// Opaque opcode-byte span emitted by the asm({...}) compiler intrinsic.
/// `bytes` is an even-length hex string of raw Bitcoin Script opcode bytes;
/// `in_arity` / `out_arity` declare the stack effect.
pub const ANFRawScript = struct { bytes: []const u8, in_arity: i32, out_arity: i32 };

// -- Internal lowering helpers (stack_lower-only). These are NOT ANFValue
// -- variants; they are parameter shapes that stack_lower adapts the
// -- canonical ANFValue variants into so that `lowerBinaryOp` / `lowerIfExpr`
// -- / `lowerForLoop` / `lowerBuiltinCall` / `lowerAssertOp` /
// -- `lowerPropertyWrite` share one implementation each. Keep them next to
// -- the ANF types because stack_lower imports via `types.` namespace.
pub const PropertyWrite = struct { name: []const u8, value_ref: []const u8 };
pub const ANFBinaryOp = struct { op: BinOperator, left: []const u8, right: []const u8, result_type: ?[]const u8 = null };
pub const ANFBuiltinCall = struct { name: []const u8, args: []const []const u8 };
pub const ANFIfExpr = struct { condition: []const u8, then_bindings: []ANFBinding, else_bindings: ?[]ANFBinding, results: []const []const u8 = &.{} };
// Legacy bridge struct adapted from ANFLoop by stack_lower.zig's loop dispatch.
// Issue #121: carries the iterator start value, step direction, and iteration
// count directly; the unroll pushes `start + n*step` on iteration `n`.
pub const ANFForLoop = struct { var_name: []const u8, start: i64, step: i64, count: u32, body_bindings: []ANFBinding };
pub const ANFLegacyAssert = struct { condition: []const u8, message: ?[]const u8 = null };

fn freeBindings(allocator: std.mem.Allocator, bindings: []ANFBinding) void {
    for (bindings) |binding| {
        switch (binding.value) {
            .@"if" => |v| { freeBindings(allocator, v.then); freeBindings(allocator, v.@"else"); allocator.destroy(v); },
            .loop => |v| { freeBindings(allocator, v.body); allocator.destroy(v); },
            else => {},
        }
    }
}

// ============================================================================
// Layer 3: Stack IR Types (output of Pass 5: Stack Lower) — maps to stack-ir.ts
// ============================================================================

pub const StackProgram = struct {
    methods: []StackMethod, contract_name: []const u8,
    properties: []ANFProperty = &.{}, constructor_params: []ParamNode = &.{},
    owned_push_data: [][]u8 = &.{},

    pub fn deinit(self: *const StackProgram, allocator: std.mem.Allocator) void {
        for (self.methods) |method| {
            if (method.instructions.len > 0) allocator.free(method.instructions);
            if (method.instruction_source_locs.len > 0) allocator.free(method.instruction_source_locs);
        }
        if (self.methods.len > 0) allocator.free(self.methods);
        for (self.owned_push_data) |data| allocator.free(data);
        if (self.owned_push_data.len > 0) allocator.free(self.owned_push_data);
    }
};
pub const StackMethod = struct {
    name: []const u8,
    /// Flat instruction sequence for direct emission (used by emitMethodScript).
    instructions: []StackInstruction = &.{},
    /// Byte buffers owned by the lowering pass and referenced by `instructions`.
    owned_push_data: [][]u8 = &.{},
    /// High-level stack operations (used by emitDispatchTable, may contain nested if).
    ops: []StackOp = &.{},
    max_stack_depth: u32 = 0,
    /// Parallel array to `instructions`: source location for each instruction (for source maps).
    instruction_source_locs: []?SourceLocation = &.{},
    /// True if this method's lowering needs the script-level OP_CODESEPARATOR
    /// the emitter places at offset 1 of the locking script (R-010).
    /// Contract-level: true for every method of a contract in which ANY method
    /// authenticates a `_codePart` witness.
    needs_code_separator: bool = false,
};

pub const StackOp = union(enum) {
    push: PushValue, dup: void, swap: void, drop: void, nip: void, over: void, rot: void, tuck: void,
    roll: u32, pick: u32, opcode: []const u8, @"if": StackIf, placeholder: Placeholder,
};
pub const StackIf = struct { then: []StackOp, @"else": ?[]StackOp = null };
pub const Placeholder = struct { param_index: u32, param_name: []const u8 };
pub const PushValue = union(enum) {
    bytes: []const u8,
    integer: i64,
    boolean: bool,
    /// Decimal-string-encoded big integer push for values that overflow `i64`.
    /// Payload is the canonical decimal text (optional leading `-`, ASCII
    /// digits, no `n` suffix, no underscores). The emitter converts it to a
    /// little-endian sign-magnitude push-data sequence — the small-int
    /// opcode shortcuts are unreachable here by construction.
    big_int_decimal: []const u8,
};

pub const StackInstruction = union(enum) {
    op: Opcode,
    push_data: []const u8,
    push_int: i64,
    push_bool: bool,
    /// Decimal-string-encoded big integer push (mirrors PushValue.big_int_decimal).
    push_big_int_decimal: []const u8,
    push_codesep_index: void,
    /// R-095 — pin SIZE(_codePart) against the code part's own DEPLOYED byte
    /// length. Consumes nothing: expects the numeric SIZE(_codePart) on top of
    /// the stack and leaves it there, aborting via OP_VERIFY when the claimed
    /// code part is not the length the deployed script actually has. The
    /// emitter reserves a FIXED-WIDTH 9-byte sequence and back-patches the
    /// length once the whole script exists.
    verify_code_part_len: VerifyCodePartLen,
    placeholder: Placeholder,
    /// Opaque opcode-byte span emitted verbatim by a raw_script ANF node.
    /// The peephole optimizer treats this as a hard barrier; the emitter
    /// writes the bytes as-is and records a `RawScriptSpan` in the artifact.
    raw_bytes: RawBytes,
};

/// Backing payload for the `verify_code_part_len` StackInstruction variant.
///
/// `delta` is the deploy-time byte growth of the template's OP_0 constructor
/// placeholders, so `deployedCodeLen = emittedTemplateLen + delta`. `exact`
/// says whether every placeholder's growth is type-determined. The pin is
/// ALWAYS an OP_NUMEQUAL equality (N-051). When `exact` is false (a
/// variable-width readonly constructor argument has no compile-time width) the
/// compile-time value is only a lower bound, so the emitter records the field
/// in the artifact's `codePartLenSlots` and the SDK writes the real deployed
/// code-part length into it at deploy time.
pub const VerifyCodePartLen = struct { delta: i64, exact: bool };

/// Backing payload for the `raw_bytes` StackInstruction variant. Bytes are
/// emitted verbatim; in_arity / out_arity describe the declared stack effect
/// and are recorded into the artifact's `rawScriptSpans` so the analyzer can
/// treat the span as one opaque stack-effect step.
pub const RawBytes = struct { bytes: []const u8, in_arity: i32, out_arity: i32 };

/// Byte range produced by a raw_script ANF node. Emitted alongside the
/// artifact so the static analyzer can skip the contents (which are opaque
/// and not guaranteed to form a well-formed opcode stream).
pub const RawScriptSpan = struct {
    offset: u32,
    length: u32,
    in_arity: i32,
    out_arity: i32,
};

// ============================================================================
// Layer 4: Artifact Types (output of Pass 6: Emit) — maps to artifact.ts
// ============================================================================

pub const RunarArtifact = struct {
    version: []const u8, compiler_version: []const u8, contract_name: []const u8,
    abi: ABI, script: []const u8, asm_text: []const u8,
    source_map: ?SourceMap = null, anf: ?*const ANFProgram = null,
    state_fields: ?[]StateField = null, constructor_slots: ?[]ConstructorSlot = null,
    code_sep_index_slots: ?[]CodeSepIndexSlot = null,
    code_separator_index: ?u32 = null, code_separator_indices: ?[]u32 = null,
    /// Byte ranges produced by raw_script ANF nodes (asm({...}) intrinsic).
    /// Null when no asm() calls were emitted. Static analyzers should skip
    /// these spans — the contents are opaque and not guaranteed to form a
    /// well-formed opcode stream.
    raw_script_spans: ?[]RawScriptSpan = null,
    build_timestamp: []const u8,
};
pub const Artifact = RunarArtifact;
pub const ABI = struct { constructor: ABIConstructor, methods: []ABIMethod };
pub const ABIConstructor = struct { params: []ABIParam };
pub const ABIMethod = struct {
    name: []const u8,
    params: []ABIParam,
    is_public: bool,
    is_terminal: bool = false,
    /// Issue #123: the BIP-143 sighash type this method's preimage/covenant is
    /// built under (from a `@sighash` directive), e.g. 0x43 for SINGLE|FORKID.
    /// Null = default ALL|FORKID (0x41); the SDK falls back to 0x41 so existing
    /// artifacts are unchanged. Emitted into the artifact JSON only when set.
    sighash_type: ?i32 = null,
};
pub const ABIParam = struct { name: []const u8, type_name: []const u8 };
pub const ConstructorSlot = struct { param_index: usize, byte_offset: usize };
pub const CodeSepIndexSlot = struct { byte_offset: usize, code_sep_index: usize };
/// N-051 — template byte offset of the first of the 4 little-endian length
/// bytes of a `verify_code_part_len` pin whose value the SDK fills in.
pub const CodePartLenSlot = struct { byte_offset: usize };
pub const StateField = struct { name: []const u8, type_name: []const u8, index: usize, initial_value: ?ConstValue = null };
pub const SourceMapping = struct { opcode_index: u32, source_file: []const u8, line: u32, column: u32 };
pub const SourceMap = struct { mappings: []SourceMapping };

// ============================================================================
// Utility
// ============================================================================

const runar_type_map = std.StaticStringMap(RunarType).initComptime(.{
    // Canonical names
    .{ "bigint", .bigint },
    .{ "boolean", .boolean },
    .{ "ByteString", .byte_string },
    .{ "PubKey", .pub_key },
    .{ "Sig", .sig },
    .{ "Addr", .addr },
    .{ "Ripemd160", .ripemd160 },
    .{ "Sha256", .sha256 },
    .{ "SigHashType", .sig_hash_type },
    .{ "SigHashPreimage", .sig_hash_preimage },
    .{ "RabinSig", .rabin_sig },
    .{ "RabinPubKey", .rabin_pub_key },
    .{ "Point", .point },
    .{ "P256Point", .p256_point },
    .{ "P384Point", .p384_point },
    .{ "OpCodeType", .op_code_type },
    .{ "FixedArray", .fixed_array },
    .{ "void", .void },
    // Aliases
    .{ "int", .bigint },
    .{ "bool", .boolean },
    .{ "bytes", .byte_string },
});

pub fn parseRunarType(type_str: []const u8) RunarType {
    return runar_type_map.get(type_str) orelse .unknown;
}

pub fn runarTypeToString(t: RunarType) []const u8 {
    return switch (t) {
        .bigint => "bigint", .boolean => "boolean", .byte_string => "ByteString",
        .pub_key => "PubKey", .sig => "Sig", .addr => "Addr", .sha256 => "Sha256",
        .ripemd160 => "Ripemd160", .sig_hash_type => "SigHashType",
        .sig_hash_preimage => "SigHashPreimage", .rabin_sig => "RabinSig",
        .rabin_pub_key => "RabinPubKey", .point => "Point",
        .p256_point => "P256Point", .p384_point => "P384Point",
        .op_code_type => "OpCodeType",
        .fixed_array => "FixedArray", .void => "void", .unknown => "unknown",
        .this_ref => "<this>",
        _ => array_type_names[@intFromEnum(t)],
    };
}

/// The spelling of every array type, as the TypeScript tier writes it.
const array_type_names = blk: {
    @setEvalBranchQuota(20000);
    var names: [256][]const u8 = @splat("");
    var v: usize = RunarType.array_step;
    while (v < names.len) : (v += 1) {
        const elem = v - RunarType.array_step;
        const base = v % RunarType.array_step;
        if (base > @intFromEnum(RunarType.this_ref)) continue;
        const inner = if (elem >= RunarType.array_step)
            names[elem]
        else if (elem == @intFromEnum(RunarType.unknown))
            "<unknown>"
        else
            runarTypeToString(@enumFromInt(elem));
        names[v] = inner ++ "[]";
    }
    break :blk names;
};

// ============================================================================
// Tests
// ============================================================================

test "ANFProgram basic construction" {
    const program = ANFProgram{ .contract_name = "Test", .parent_class = .stateful_smart_contract, .properties = &.{}, .constructor = .{ .params = &.{}, .assertions = &.{} }, .methods = &.{} };
    try std.testing.expect(program.contract_name.len > 0);
}

test "critical opcode byte values match Bitcoin Script spec" {
    try std.testing.expectEqual(@as(u8, 0x76), @intFromEnum(Opcode.op_dup));
    try std.testing.expectEqual(@as(u8, 0xac), @intFromEnum(Opcode.op_checksig));
    try std.testing.expectEqual(@as(u8, 0xa9), @intFromEnum(Opcode.op_hash160));
    try std.testing.expectEqual(@as(u8, 0x87), @intFromEnum(Opcode.op_equal));
    try std.testing.expectEqual(@as(u8, 0x88), @intFromEnum(Opcode.op_equalverify));
    try std.testing.expectEqual(@as(u8, 0x63), @intFromEnum(Opcode.op_if));
    try std.testing.expectEqual(@as(u8, 0x67), @intFromEnum(Opcode.op_else));
    try std.testing.expectEqual(@as(u8, 0x68), @intFromEnum(Opcode.op_endif));
    try std.testing.expectEqual(@as(u8, 0x6a), @intFromEnum(Opcode.op_return));
    try std.testing.expectEqual(@as(u8, 0x00), @intFromEnum(Opcode.op_0));
    try std.testing.expectEqual(@as(u8, 0x51), @intFromEnum(Opcode.op_1));
    try std.testing.expectEqual(@as(u8, 0xab), @intFromEnum(Opcode.op_codeseparator));
    try std.testing.expectEqual(@as(u8, 0x69), @intFromEnum(Opcode.op_verify));
    try std.testing.expectEqual(@as(u8, 0x75), @intFromEnum(Opcode.op_drop));
    try std.testing.expectEqual(@as(u8, 0x77), @intFromEnum(Opcode.op_nip));
    try std.testing.expectEqual(@as(u8, 0x7c), @intFromEnum(Opcode.op_swap));
    try std.testing.expectEqual(@as(u8, 0x93), @intFromEnum(Opcode.op_add));
    try std.testing.expectEqual(@as(u8, 0x94), @intFromEnum(Opcode.op_sub));
    try std.testing.expectEqual(@as(u8, 0x7e), @intFromEnum(Opcode.op_cat));
    try std.testing.expectEqual(@as(u8, 0xa8), @intFromEnum(Opcode.op_sha256));
}

test "Opcode aliases" {
    try std.testing.expectEqual(Opcode.op_0, OP_FALSE);
    try std.testing.expectEqual(Opcode.op_1, OP_TRUE);
}

test "BinOperator round-trip" {
    inline for (std.meta.fields(BinOperator)) |field| {
        const op: BinOperator = @enumFromInt(field.value);
        try std.testing.expect(BinOperator.fromTsString(op.toTsString()) != null);
    }
}

test "UnaryOperator round-trip" {
    inline for (std.meta.fields(UnaryOperator)) |field| {
        const op: UnaryOperator = @enumFromInt(field.value);
        try std.testing.expect(UnaryOperator.fromTsString(op.toTsString()) != null);
    }
}

test "PrimitiveTypeName round-trip" {
    inline for (std.meta.fields(PrimitiveTypeName)) |field| {
        const ptn: PrimitiveTypeName = @enumFromInt(field.value);
        try std.testing.expect(PrimitiveTypeName.fromTsString(ptn.toTsString()) != null);
    }
}

test "ParentClass round-trip" {
    try std.testing.expectEqual(ParentClass.smart_contract, ParentClass.fromTsString("SmartContract").?);
    try std.testing.expectEqual(ParentClass.stateful_smart_contract, ParentClass.fromTsString("StatefulSmartContract").?);
    try std.testing.expectEqual(ParentClass.unsafe_smart_contract, ParentClass.fromTsString("UnsafeSmartContract").?);
}

test "ConstValue equality" {
    try std.testing.expect((ConstValue{ .integer = 42 }).eql(.{ .integer = 42 }));
    try std.testing.expect(!(ConstValue{ .integer = 42 }).eql(.{ .integer = 99 }));
    try std.testing.expect(!(ConstValue{ .integer = 42 }).eql(.{ .boolean = true }));
    try std.testing.expect((ConstValue{ .string = "a" }).eql(.{ .string = "a" }));
}

test "StackOp union tags are constructible and distinguishable" {
    const a = StackOp{ .dup = {} };
    const b = StackOp{ .push = .{ .integer = 42 } };
    const c = StackOp{ .opcode = "OP_ADD" };
    try std.testing.expect(std.meta.activeTag(a) == .dup);
    try std.testing.expect(std.meta.activeTag(b) == .push);
    try std.testing.expect(std.meta.activeTag(c) == .opcode);
    try std.testing.expect(std.meta.activeTag(a) != std.meta.activeTag(b));
}

test "DiagnosticSeverity and CompilerDiagnostic" {
    const diag = CompilerDiagnostic{ .message = "err", .location = .{ .file = "f", .line = 1, .column = 1 }, .severity = .@"error" };
    try std.testing.expect(diag.location != null);
}

test "runarTypeToString" {
    try std.testing.expectEqualStrings("bigint", runarTypeToString(.bigint));
    try std.testing.expectEqualStrings("PubKey", runarTypeToString(.pub_key));
}

test "parseRunarType canonical names" {
    try std.testing.expectEqual(RunarType.bigint, parseRunarType("bigint"));
    try std.testing.expectEqual(RunarType.boolean, parseRunarType("boolean"));
    try std.testing.expectEqual(RunarType.byte_string, parseRunarType("ByteString"));
    try std.testing.expectEqual(RunarType.pub_key, parseRunarType("PubKey"));
    try std.testing.expectEqual(RunarType.sig, parseRunarType("Sig"));
    try std.testing.expectEqual(RunarType.addr, parseRunarType("Addr"));
    try std.testing.expectEqual(RunarType.void, parseRunarType("void"));
    try std.testing.expectEqual(RunarType.unknown, parseRunarType("NonExistentType"));
}

test "parseRunarType aliases" {
    try std.testing.expectEqual(RunarType.bigint, parseRunarType("int"));
    try std.testing.expectEqual(RunarType.boolean, parseRunarType("bool"));
    try std.testing.expectEqual(RunarType.byte_string, parseRunarType("bytes"));
}

test "typeNodeToRunarType" {
    try std.testing.expectEqual(RunarType.bigint, typeNodeToRunarType(.{ .primitive_type = .bigint }));
    try std.testing.expectEqual(RunarType.pub_key, typeNodeToRunarType(.{ .primitive_type = .pub_key }));
    try std.testing.expectEqual(RunarType.void, typeNodeToRunarType(.{ .primitive_type = .void }));
    try std.testing.expectEqual(RunarType.unknown, typeNodeToRunarType(.{ .custom_type = "MyType" }));
    const elem_node = TypeNode{ .primitive_type = .bigint };
    try std.testing.expectEqual(RunarType.fixed_array, typeNodeToRunarType(.{ .fixed_array_type = .{ .element = &elem_node, .length = 4 } }));
}

test "StateField with initial_value" {
    const field = StateField{ .name = "c", .type_name = "bigint", .index = 0, .initial_value = .{ .integer = 0 } };
    try std.testing.expect(field.initial_value != null);
}

/// Name prefix for the temporaries ANF lowering appends to BOTH arms of an
/// if-statement that merges two or more locals.
///
/// An `if` carries one value, so post-branch references to a merged local can
/// only be rewired by aliasing when there is exactly ONE of them. For two or
/// more, both arms instead end with an identical K-binding block — K copies
/// into `__merge$0..K-1`, then K rebinds of the locals from those temps —
/// which leaves the merged values on top in the same canonical order whichever
/// branch runs. Stack lowering recognises that trailing block by this prefix,
/// trims each arm down to the K results, and adopts them by name.
///
/// The prefix is part of the ANF wire format: all seven compilers emit and
/// recognise the same block.
pub const merged_local_temp_prefix = "__merge$";
