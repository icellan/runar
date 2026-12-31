//! Pass 2: Validate
//!
//! Validates the Rúnar AST against the language subset constraints.
//! This pass does NOT modify the AST; it only reports errors and warnings.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::ast::*;
use super::diagnostic::Diagnostic;
use super::input_limits::{call_depth_message, MAX_CALL_DEPTH};

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Result of validation.
pub struct ValidationResult {
    pub errors: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
}

impl ValidationResult {
    /// Get error messages as plain strings (for backward compatibility).
    pub fn error_strings(&self) -> Vec<String> {
        self.errors.iter().map(|d| d.format_message()).collect()
    }
    /// Get warning messages as plain strings (for backward compatibility).
    pub fn warning_strings(&self) -> Vec<String> {
        self.warnings.iter().map(|d| d.format_message()).collect()
    }
}

/// Validate a parsed Rúnar AST against the language subset constraints.
pub fn validate(contract: &ContractNode) -> ValidationResult {
    let mut errors: Vec<Diagnostic> = Vec::new();
    let mut warnings: Vec<Diagnostic> = Vec::new();

    validate_properties(contract, &mut errors, &mut warnings);
    validate_constructor(contract, &mut errors);
    validate_methods(contract, &mut errors, &mut warnings);
    check_injected_param_writes(contract, &mut errors);
    let call_depth_exceeded = check_no_recursion(contract, &mut errors);
    check_reserved_names(contract, &mut errors);
    check_redeclarations(contract, &mut errors);
    check_duplicate_methods(contract, &mut errors);
    check_duplicate_properties_and_params(contract, &mut errors);
    check_builtin_captured_by_private_method(contract, &mut errors);
    // N-180: the Rabin-provenance and sighash passes walk the private-method
    // call graph; past MAX_CALL_DEPTH that walk is the very depth the limit
    // refuses, so stop here.
    if call_depth_exceeded {
        return ValidationResult { errors, warnings };
    }
    check_rabin_pubkey_provenance(contract, &mut errors);

    // Issue #123: reject preimage-field reads / output bindings that are
    // unsound under a method's declared @sighash mode (security core). This
    // pass emits both errors (unsound usages) and warnings (e.g. an explicit
    // single-output SINGLE covenant whose same-index value cannot be pinned
    // statically), so route each diagnostic to the matching bucket.
    // D25: classify the contract's continuation binding and resolve the
    // effective sighash of a mutate-only contract's continuation methods
    // (SINGLE) BEFORE the field checks, so they and every later check see the
    // effective mode. Pass 2 takes the AST by reference, so the resolution
    // runs on a copy here; the source pipelines apply the same (idempotent)
    // resolution to the contract they carry on (continuation_binding.rs).
    let mut resolved = contract.clone();
    for d in super::continuation_binding::resolve_continuation_binding(&mut resolved) {
        match d.severity {
            super::diagnostic::Severity::Warning => warnings.push(d),
            _ => errors.push(d),
        }
    }
    let contract = &resolved;

    for d in super::sighash_validate::validate_sighash_usage(contract) {
        match d.severity {
            super::diagnostic::Severity::Warning => warnings.push(d),
            _ => errors.push(d),
        }
    }

    // #199: a stateful contract none of whose public methods is terminal or
    // sizes its own outputs can never release its satoshis (advisory only;
    // see continuation_rules.rs).
    let summary = super::side_effect_summary::compute_side_effect_summary(contract);
    if let Some(msg) = super::continuation_rules::release_trap_warning(contract, &summary) {
        warnings.push(Diagnostic::warning(msg, None));
    }

    // F-0935: a key listed twice in one checkMultiSig list counts twice (advisory only).
    for msg in super::multisig_repeated_key::repeated_multi_sig_key_warnings(contract) {
        warnings.push(Diagnostic::warning(msg, None));
    }

    ValidationResult { errors, warnings }
}

/// GK-BUG-015: a contract cannot declare two methods with the same name.
/// Every name-keyed later pass (side-effect summary, private-method lookup,
/// the affine consumption fixpoint, stack lowering) assumes one body per
/// name; with two they disagree. Anchored on each repeat.
fn check_duplicate_methods(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    let mut seen: HashSet<&str> = HashSet::new();
    for m in &contract.methods {
        if !seen.insert(m.name.as_str()) {
            errors.push(Diagnostic::error(
                format!(
                    "method '{}' is already declared in this contract and cannot be re-declared",
                    m.name
                ),
                Some(m.source_location.clone()),
            ));
        }
    }
}

/// F-0176: a contract cannot declare two properties with the same name, and a
/// method (constructor and private helpers included) cannot declare two
/// parameters with the same name. Both are resolved by name after the parser,
/// so the second declaration silently stood in for the first. Anchored on each
/// repeat (a parameter on its method).
fn check_duplicate_properties_and_params(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    let mut props: HashSet<&str> = HashSet::new();
    for p in &contract.properties {
        if !props.insert(p.name.as_str()) {
            errors.push(Diagnostic::error(
                format!(
                    "property '{}' is already declared in this contract and cannot be re-declared",
                    p.name
                ),
                Some(p.source_location.clone()),
            ));
        }
    }
    for m in std::iter::once(&contract.constructor).chain(contract.methods.iter()) {
        let mut params: HashSet<&str> = HashSet::new();
        for p in &m.params {
            if !params.insert(p.name.as_str()) {
                errors.push(Diagnostic::error(
                    format!(
                        "parameter '{}' is already declared in method '{}' and cannot be re-declared",
                        p.name, m.name
                    ),
                    Some(m.source_location.clone()),
                ));
            }
        }
    }
}

/// A name's case- and underscore-insensitive spelling.
pub(crate) fn builtin_lookalike_key(name: &str) -> String {
    name.chars().filter(|c| *c != '_').collect::<String>().to_ascii_lowercase()
}

/// The keys of every built-in function name. A method name whose key is in
/// this set is spelled like a builtin, ignoring case and underscores. The
/// comparison is loose because the snake_case surfaces spell builtins
/// differently (`safe_div`, `verify_wots`) and the tiers do not agree on the
/// AST name such a spelling gets as a METHOD name (`safediv` in some,
/// `safeDiv` in others); folding both onto one key is what makes the seven
/// verdicts agree. `int_to_str` is the one spelling of a builtin (`int2str`)
/// the key does not fold.
pub(crate) fn builtin_lookalike_keys() -> HashSet<String> {
    let mut keys: HashSet<String> = super::typecheck::builtin_function_names()
        .iter()
        .map(|b| builtin_lookalike_key(b))
        .collect();
    keys.insert("inttostr".to_string());
    keys
}

/// F-0187: builtin aliases that a surface parser resolves at a call site but
/// that `builtin_lookalike_key` does not fold onto their built-in, as
/// (lookalike key, built-in key) pairs per source format. A helper declared
/// with one of these spellings (`fun reverse_byte_string`) is declared under
/// the generic snake->camel name (`reverseByteString`) in some tiers while a
/// bare call of it resolves to the built-in (`reverseBytes`) in others. Only
/// the call-site formats carry entries: on `.runar.rb` / `.zig` / `.sol` /
/// `.java` these spellings are not aliases and every tier compiles the helper.
fn surface_builtin_alias_keys(format: &str) -> &'static [(&'static str, &'static str)] {
    match format {
        "py" => &[("inttostr", "int2str")],
        "rs" => &[
            ("reversebytestring", "reversebytes"),
            ("boolcast", "bool"),
            ("bin2numbig", "bin2num"),
            ("num2binbig", "num2bin"),
        ],
        "move" => &[("reversebytestring", "reversebytes"), ("boolcast", "bool")],
        _ => &[],
    }
}

/// F-0187: the lookalike key of `name` on a `.runar.<format>` source, with
/// that format's alias spellings folded onto their built-in.
fn surface_builtin_lookalike_key(name: &str, format: &str) -> String {
    let key = builtin_lookalike_key(name);
    for (alias, builtin) in surface_builtin_alias_keys(format) {
        if key == *alias {
            return builtin.to_string();
        }
    }
    key
}

/// F-0033: a private method cannot capture a call the source spells as a
/// built-in. The type checker resolves a bare call `f(...)` to the builtin;
/// ANF lowering resolves the same name to a private method when one exists.
/// Surface parsers make the two names collide where the author wrote them
/// differently (`def _check_sig` vs `check_sig(...)`, a method `checkSig` vs
/// `runar.CheckSig(...)`), and the contract compiled to the helper's body with
/// no OP_CHECKSIG. Two rules, keyed on the source format:
///
///   - `.runar.py` / `.runar.rs` / `.runar.go` / `.runar.move`: a method is
///     called through its receiver there, so a bare callee is the built-in.
///     Refuse the bare call when a private method is spelled the same way.
///     The helper stays legal while it is only called through the receiver.
///   - `.runar.zig` / `.runar.rb` / `.runar.sol` / `.runar.java`: a bare name
///     there can also call an own method, and several parsers rewrite it into
///     a receiver call before this pass, so the call cannot be told apart
///     here. Refuse the private method at its declaration.
///
/// F-0187: on the call-site formats a surface's builtin alias spellings
/// (`reverse_byte_string`, `bool_cast`, `int_to_str`, ...) are folded onto
/// their built-in before comparing (see `surface_builtin_lookalike_key`), so a
/// helper spelled like an alias is refused the same way in every tier.
///
/// `.runar.ts` is not covered here: names are exact there, and the type checker
/// refuses the bare call a private method would capture (F-0029).
fn check_builtin_captured_by_private_method(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    // The suffix selects the parser ignoring case (GK-GAP-005), so match it that way.
    let source_file = contract.source_file.to_ascii_lowercase();
    let format = match source_file.rfind(".runar.") {
        Some(i) => &source_file[i + ".runar.".len()..],
        None => "",
    };
    let at_call = matches!(format, "py" | "rs" | "go" | "move");
    let at_declaration = matches!(format, "zig" | "rb" | "sol" | "java");
    if !at_call && !at_declaration {
        return;
    }
    if !contract.methods.iter().any(|m| m.visibility == Visibility::Private) {
        return;
    }

    let keys = builtin_lookalike_keys();
    let mut lookalikes: HashMap<String, String> = HashMap::new();
    for m in &contract.methods {
        let key = surface_builtin_lookalike_key(&m.name, format);
        if m.visibility != Visibility::Private || !keys.contains(&key) {
            continue;
        }
        lookalikes.entry(key).or_insert_with(|| m.name.clone());
        if at_declaration {
            errors.push(Diagnostic::error(
                format!(
                    "Private method '{}' is named like a built-in function (ignoring case and underscores), which a .runar.{} source cannot tell apart from the built-in; rename the method.",
                    m.name, format
                ),
                Some(m.source_location.clone()),
            ));
        }
    }
    if !at_call || lookalikes.is_empty() {
        return;
    }

    let mut reported: HashSet<String> = HashSet::new();
    for m in &contract.methods {
        walk_expressions_in_body(&m.body, &mut |expr: &Expression| {
            let Expression::CallExpr { callee, .. } = expr else { return };
            let Expression::Identifier { name, source_location } = callee.as_ref() else { return };
            let key = surface_builtin_lookalike_key(name, format);
            let Some(shadow) = lookalikes.get(&key) else { return };
            if !reported.insert(key) {
                return;
            }
            errors.push(Diagnostic::error(
                format!(
                    "Private method '{}' is named like a built-in function (ignoring case and underscores), so the call to '{}' is ambiguous; rename the method.",
                    shadow, name
                ),
                Some(source_location.clone().unwrap_or_else(|| m.source_location.clone())),
            ));
        });
    }
}

/// N-509: a local cannot be re-declared in the same scope (spec/grammar.md,
/// Statement Restrictions). A scope is one statement list -- a method or
/// constructor body, an if branch, an else branch, a loop body -- and a
/// method's parameters belong to its body's top-level list. A declaration in a
/// NESTED list that reuses an outer name (shadowing) is not a re-declaration;
/// the spec is silent on it and every tier lowers it as the renamed program.
/// The loop iterator lives in the loop header, not in the body list.
fn check_redeclarations(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    use std::collections::HashSet;
    fn walk(stmts: &[Statement], declared: &mut HashSet<String>, errors: &mut Vec<Diagnostic>) {
        for s in stmts {
            match s {
                Statement::VariableDecl { name, source_location, .. } => {
                    if !declared.insert(name.clone()) {
                        errors.push(Diagnostic::error(
                            format!("'{}' is already declared in this scope and cannot be re-declared", name),
                            Some(source_location.clone()),
                        ));
                    }
                }
                Statement::IfStatement { then_branch, else_branch, .. } => {
                    walk(then_branch, &mut HashSet::new(), errors);
                    if let Some(e) = else_branch {
                        walk(e, &mut HashSet::new(), errors);
                    }
                }
                Statement::ForStatement { body, .. } => {
                    walk(body, &mut HashSet::new(), errors);
                }
                _ => {}
            }
        }
    }

    for method in std::iter::once(&contract.constructor).chain(contract.methods.iter()) {
        let mut declared: HashSet<String> = method.params.iter().map(|p| p.name.clone()).collect();
        walk(&method.body, &mut declared, errors);
    }
}

/// N-065 / N-060: refuse a declared identifier spelled like a name a compiler
/// pass mints (see `reserved_names.rs`). Checks properties, method names,
/// constructor and method parameters, locals and loop variables. A stateful
/// `txPreimage` PROPERTY keeps its older, dedicated diagnostic (V27).
fn check_reserved_names(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    use super::reserved_names::{is_reserved_source_name, reserved_name_message};
    let stateful = contract.parent_class == "StatefulSmartContract";
    fn walk(stmts: &[Statement], stateful: bool, errors: &mut Vec<Diagnostic>) {
        for s in stmts {
            match s {
                Statement::VariableDecl { name, source_location, .. } => {
                    if is_reserved_source_name(name, stateful) {
                        errors.push(Diagnostic::error(reserved_name_message(name), Some(source_location.clone())));
                    }
                }
                Statement::IfStatement { then_branch, else_branch, .. } => {
                    walk(then_branch, stateful, errors);
                    if let Some(e) = else_branch {
                        walk(e, stateful, errors);
                    }
                }
                Statement::ForStatement { init, body, .. } => {
                    walk(std::slice::from_ref(init.as_ref()), stateful, errors);
                    walk(body, stateful, errors);
                }
                _ => {}
            }
        }
    }

    for prop in &contract.properties {
        if stateful && prop.name == "txPreimage" {
            continue;
        }
        if is_reserved_source_name(&prop.name, stateful) {
            errors.push(Diagnostic::error(reserved_name_message(&prop.name), Some(prop.source_location.clone())));
        }
    }
    for method in std::iter::once(&contract.constructor).chain(contract.methods.iter()) {
        if method.name != "constructor" && is_reserved_source_name(&method.name, stateful) {
            errors.push(Diagnostic::error(reserved_name_message(&method.name), Some(method.source_location.clone())));
        }
        for p in &method.params {
            if is_reserved_source_name(&p.name, stateful) {
                errors.push(Diagnostic::error(reserved_name_message(&p.name), Some(method.source_location.clone())));
            }
        }
        walk(&method.body, stateful, errors);
    }
}

// ---------------------------------------------------------------------------
// Valid primitive types for properties
// ---------------------------------------------------------------------------

fn is_valid_property_primitive(name: &PrimitiveTypeName) -> bool {
    match name {
        PrimitiveTypeName::Bigint
        | PrimitiveTypeName::Boolean
        | PrimitiveTypeName::ByteString
        | PrimitiveTypeName::PubKey
        | PrimitiveTypeName::Sig
        | PrimitiveTypeName::Sha256
        | PrimitiveTypeName::Ripemd160
        | PrimitiveTypeName::Addr
        | PrimitiveTypeName::SigHashPreimage
        | PrimitiveTypeName::RabinSig
        | PrimitiveTypeName::RabinPubKey
        | PrimitiveTypeName::Point
        | PrimitiveTypeName::P256Point
        | PrimitiveTypeName::P384Point => true,
        PrimitiveTypeName::Void => false,
    }
}

// ---------------------------------------------------------------------------
// Property validation
// ---------------------------------------------------------------------------

/// The diagnostic every tier shares (R3-GK010-GAPS, generalised by D9).
pub fn preimage_property_message(name: &str) -> String {
    format!(
        "property '{}' cannot hold a SigHashPreimage: a preimage stored in a property was fixed before \
         the spending transaction existed, so it can never pass checkPreimage() and every field an \
         extractor reads from it is unverified",
        name
    )
}

/// `SigHashPreimage`, or a (nested) FixedArray of it.
fn holds_sig_hash_preimage(t: &TypeNode) -> bool {
    match t {
        TypeNode::FixedArray { element, .. } => holds_sig_hash_preimage(element),
        TypeNode::Primitive(p) => *p == PrimitiveTypeName::SigHashPreimage,
        TypeNode::Custom(_) => false,
    }
}

fn validate_properties(contract: &ContractNode, errors: &mut Vec<Diagnostic>, warnings: &mut Vec<Diagnostic>) {
    for prop in &contract.properties {
        validate_property_type(&prop.prop_type, &prop.source_location, errors);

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
        if holds_sig_hash_preimage(&prop.prop_type) {
            errors.push(Diagnostic::error(
                preimage_property_message(&prop.name),
                Some(prop.source_location.clone()),
            ));
        }

        // V27: Error when any property is named `txPreimage`
        if prop.name == "txPreimage" {
            errors.push(Diagnostic::error(
                "'txPreimage' is a reserved implicit parameter name and must not be used as a property name", Some(prop.source_location.clone())
            ));
        }

        // Validate initializer if present. FixedArray properties accept an
        // array literal of literal elements (recursively, for nested arrays);
        // other properties accept a plain literal value. Mirrors the TS
        // validator in `02-validate.ts` and the Go peer in `validator.go`.
        if let Some(init) = &prop.initializer {
            if matches!(prop.prop_type, TypeNode::FixedArray { .. }) {
                if !is_array_literal_of_literals(init) {
                    errors.push(Diagnostic::error(
                        format!(
                            "property '{}' initializer must be an array literal of literal values",
                            prop.name
                        ),
                        Some(prop.source_location.clone()),
                    ));
                }
            } else if !is_literal_expression(init) {
                errors.push(Diagnostic::error(
                    format!(
                        "property '{}' initializer must be a literal value",
                        prop.name
                    ),
                    Some(prop.source_location.clone()),
                ));
            }

            // F-265: the shape checks above only ask "is this a literal node
            // at all?" -- they never validate a ByteStringLiteral's HEX
            // FORMAT. That check lives in `validate_expression`'s
            // `ByteStringLiteral` arm, which a method body reaches via the
            // statement walk but a property INITIALIZER never did: it is
            // read directly off `prop.initializer` here and is not part of
            // that walk. A malformed hex literal (e.g. `"zzz" as
            // ByteString`, or `toByteString('zzz')`) used to sail through
            // this pass and only surface two passes later as an opaque
            // stack-lowering error with no source location --
            // `validate_expression` recurses into array elements and
            // `toByteString(...)` args, so this also covers FixedArray
            // initializer elements.
            validate_expression(init, errors);
        }
    }

    // SmartContract (and the asm-escape-hatch UnsafeSmartContract) require all
    // properties to be readonly.
    if contract.parent_class == "SmartContract" || contract.parent_class == "UnsafeSmartContract" {
        for prop in &contract.properties {
            if !prop.readonly {
                errors.push(Diagnostic::error(format!(
                    "property '{}' in {} must be readonly. Use StatefulSmartContract for mutable state.",
                    prop.name, contract.parent_class
                ), Some(prop.source_location.clone())));
            }
        }
    }

    // V26: Warn when a StatefulSmartContract has no mutable (non-readonly) properties
    if contract.parent_class == "StatefulSmartContract" {
        let has_mutable = contract.properties.iter().any(|p| !p.readonly);
        if !has_mutable {
            warnings.push(Diagnostic::warning(
                "StatefulSmartContract has no mutable properties; consider using SmartContract instead", Some(contract.constructor.source_location.clone())
            ));
        }
    }
}

/// Reports whether the expression is a literal allowed as a property
/// initializer (bigint, bool, bytestring, or a negated bigint literal).
/// Mirrors the TS/Go validator helpers.
fn is_literal_expression(expr: &Expression) -> bool {
    match expr {
        Expression::BigIntLiteral { .. }
        | Expression::BoolLiteral { .. }
        | Expression::ByteStringLiteral { .. } => true,
        Expression::UnaryExpr { op, operand, .. } => {
            *op == UnaryOp::Neg && matches!(operand.as_ref(), Expression::BigIntLiteral { .. })
        }
        // `toByteString('<hex>')` IS the ByteStringLiteral production -- see
        // spec/grammar.md section 11:
        //
        //     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
        //
        // 0e192af6 folded it in ANF lowering, which covers every EXPRESSION
        // position. This check runs on the AST, BEFORE ANF lowering, so an
        // initializer still arrives here as a call node and was refused -- in
        // the one position THIS tier's surface needs it, since the Rust DSL
        // writes initializers as assignments inside `init()` that the parser
        // LIFTS into `PropertyNode.initializer`, and a bare `"1976a914"` is a
        // `&str` that cannot be assigned to a `ByteString` (`Vec<u8>`).
        //
        // Accepting it here is only half the job: `extract_literal_value` in
        // anf_lower.rs must UNWRAP the same shape, or the property validates
        // and then loses its default entirely.
        //
        // Literal argument ONLY. `toByteString(x)` for a non-literal `x` is
        // not this production and stays a non-literal initializer.
        _ => is_to_byte_string_literal(expr),
    }
}

/// Reports whether the expression is the `toByteString(<literal>)`
/// ByteStringLiteral production. Peer of the TS helper of the same name in
/// `02-validate.ts`.
pub(crate) fn is_to_byte_string_literal(expr: &Expression) -> bool {
    let Expression::CallExpr { callee, args, .. } = expr else {
        return false;
    };
    let Expression::Identifier { name, .. } = callee.as_ref() else {
        return false;
    };
    name == "toByteString"
        && args.len() == 1
        && matches!(args[0], Expression::ByteStringLiteral { .. })
}

/// Reports whether the expression is an array literal whose elements are all
/// literal values (recursively, for nested FixedArray initializers).
fn is_array_literal_of_literals(expr: &Expression) -> bool {
    let Expression::ArrayLiteral { elements } = expr else {
        return false;
    };
    elements.iter().all(|el| match el {
        Expression::ArrayLiteral { .. } => is_array_literal_of_literals(el),
        _ => is_literal_expression(el),
    })
}

fn validate_property_type(type_node: &TypeNode, loc: &SourceLocation, errors: &mut Vec<Diagnostic>) {
    match type_node {
        TypeNode::Primitive(name) => {
            if !is_valid_property_primitive(name) {
                errors.push(Diagnostic::error(format!("Property type '{}' is not valid", name.as_str()), Some(loc.clone())));
            }
        }
        TypeNode::FixedArray { element, length } => {
            if *length == 0 {
                errors.push(Diagnostic::error("FixedArray length must be a positive integer", Some(loc.clone())));
            }
            validate_property_type(element, loc, errors);
        }
        TypeNode::Custom(name) => {
            errors.push(Diagnostic::error(format!(
                "Unsupported type '{}' in property declaration. Use one of: bigint, boolean, ByteString, PubKey, Sig, Sha256, Ripemd160, Addr, SigHashPreimage, RabinSig, RabinPubKey, Point, P256Point, P384Point, or FixedArray<T, N>",
                name
            ), Some(loc.clone())));
        }
    }
}

// ---------------------------------------------------------------------------
// Constructor validation
// ---------------------------------------------------------------------------

fn validate_constructor(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    let ctor = &contract.constructor;
    let prop_names: HashSet<String> = contract.properties.iter().map(|p| p.name.clone()).collect();

    // Check that constructor has a super() call as first statement
    if ctor.body.is_empty() {
        errors.push(Diagnostic::error("Constructor must call super() as its first statement", Some(ctor.source_location.clone())));
        return;
    }

    if !is_super_call(&ctor.body[0]) {
        errors.push(Diagnostic::error("Constructor must call super() as its first statement", Some(ctor.source_location.clone())));
    }

    // Check that all properties are assigned in constructor
    let mut assigned_props = HashSet::new();
    for stmt in &ctor.body {
        if let Statement::Assignment { target, .. } = stmt {
            if let Expression::PropertyAccess { property, .. } = target {
                assigned_props.insert(property.clone());
            }
        }
    }

    // Properties with initializers don't need constructor assignments
    let props_with_init: HashSet<String> = contract
        .properties
        .iter()
        .filter(|p| p.initializer.is_some())
        .map(|p| p.name.clone())
        .collect();

    for prop_name in &prop_names {
        if !assigned_props.contains(prop_name) && !props_with_init.contains(prop_name) {
            errors.push(Diagnostic::error(format!(
                "Property '{}' must be assigned in the constructor",
                prop_name
            ), Some(ctor.source_location.clone())));
        }
    }

    // Validate constructor params have type annotations
    for param in &ctor.params {
        if let TypeNode::Custom(ref name) = param.param_type {
            if name == "unknown" {
                errors.push(Diagnostic::error(format!(
                    "Constructor parameter '{}' must have a type annotation",
                    param.name
                ), Some(ctor.source_location.clone())));
            } else if name != "StatefulContext" {
                // N-325: a named type that is not a Rúnar type is refused.
                // `StatefulContext` is the explicit context parameter of the
                // Zig/Go/Move stateful surfaces, dropped by ANF lowering.
                errors.push(Diagnostic::error(format!(
                    "Type '{}' of parameter '{}' in constructor is not a Rúnar type",
                    name, param.name
                ), Some(ctor.source_location.clone())));
            }
        }
        if matches!(param.param_type, TypeNode::FixedArray { .. }) {
            errors.push(Diagnostic::error(
                format!(
                    "Constructor parameter '{}' cannot be a FixedArray. Use initialized properties or pass each element as a separate parameter.",
                    param.name
                ),
                Some(ctor.source_location.clone()),
            ));
        }
    }

    // Validate statements in constructor body
    for stmt in &ctor.body {
        validate_statement(stmt, contract, errors);
    }

    validate_constructor_slot_bijection(contract, errors);

    for (message, loc) in super::constructor_writes::find_ignored_constructor_writes(contract) {
        errors.push(Diagnostic::error(message, Some(loc)));
    }
}

/// Enforce the NEW-002 invariant: every constructor parameter initialises
/// exactly one property that needs a deploy-time value, and the i-th parameter
/// initialises the i-th such property.
///
/// A property's deploy-time value comes from a constructor ARGUMENT, and the
/// artifact addresses those arguments POSITIONALLY: the ABI constructor params
/// come from the constructor SIGNATURE while a constructor slot's `paramIndex`
/// is an index into the properties with no `initial_value`, and the SDK splices
/// `constructorArgs[slot.paramIndex]` into the slot's bytes. Two independently
/// built lists, assumed to line up. Where they disagree a deploy argument lands
/// in ANOTHER property's slot, silently — a deployed contract authorising a
/// value the developer never passed for that property.
///
/// "Needs a deploy-time value" mirrors `constructor_assigned_properties` in
/// `anf_lower.rs` exactly: a property carries a compile-time `initial_value`
/// iff it has an initializer the constructor does NOT override by assigning it
/// a bare parameter.
fn validate_constructor_slot_bijection(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    let ctor = &contract.constructor;
    let param_index: HashMap<&str, usize> = ctor
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| (p.name.as_str(), i))
        .collect();

    // property -> distinct bare parameters assigned to it; a property with any
    // non-parameter assignment is recorded with an EMPTY set.
    let mut prop_to_params: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut param_to_props: HashMap<String, BTreeSet<String>> = HashMap::new();
    for stmt in &ctor.body {
        let Statement::Assignment { target, value, .. } = stmt else {
            continue;
        };
        let Expression::PropertyAccess { property, .. } = target else {
            continue;
        };
        match value {
            Expression::Identifier { name, .. } if param_index.contains_key(name.as_str()) => {
                prop_to_params
                    .entry(property.clone())
                    .or_default()
                    .insert(name.clone());
                param_to_props
                    .entry(name.clone())
                    .or_default()
                    .insert(property.clone());
            }
            _ => {
                prop_to_params.entry(property.clone()).or_default();
            }
        }
    }

    let before = errors.len();

    // (a) One parameter feeding several properties: only one of them could own
    // the argument, so the rest keep a default or deploy undefined.
    for param in &ctor.params {
        let props = param_to_props.get(&param.name);
        if props.map(BTreeSet::len).unwrap_or(0) > 1 {
            let names: Vec<&str> = props.unwrap().iter().map(String::as_str).collect();
            errors.push(Diagnostic::error(
                format!(
                    "Constructor parameter '{}' initialises more than one property ({}). \
                     Each constructor parameter is spliced into exactly one property's \
                     deploy-time slot, so only the first would receive the argument. \
                     Declare one parameter per property.",
                    param.name,
                    names.join(", ")
                ),
                Some(ctor.source_location.clone()),
            ));
        }
    }

    // (b) One property fed by several parameters — no single argument owns it.
    for prop in &contract.properties {
        let params = prop_to_params.get(&prop.name);
        if params.map(BTreeSet::len).unwrap_or(0) > 1 {
            let names: Vec<&str> = params.unwrap().iter().map(String::as_str).collect();
            errors.push(Diagnostic::error(
                format!(
                    "Property '{}' is assigned more than one constructor parameter ({}). \
                     Each property that needs a deploy-time value corresponds to exactly \
                     one constructor parameter.",
                    prop.name,
                    names.join(", ")
                ),
                Some(ctor.source_location.clone()),
            ));
        }
    }

    // (c) A property that needs a deploy-time value but whose constructor
    // assignment is not a parameter. A property assigned NOTHING is already
    // reported above, so it is skipped here rather than double-reported.
    for prop in &contract.properties {
        if prop.initializer.is_some() {
            continue;
        }
        match prop_to_params.get(&prop.name) {
            Some(params) if params.is_empty() => {
                errors.push(Diagnostic::error(
                    format!(
                        "Property '{}' has no initializer and is not assigned a constructor \
                         parameter, so it has no deploy-time value. The constructor body is \
                         not compiled into the locking script — give the property a literal \
                         initializer or assign it a constructor parameter (this.{} = {}).",
                        prop.name, prop.name, prop.name
                    ),
                    Some(ctor.source_location.clone()),
                ));
            }
            _ => {}
        }
    }

    // (d) A parameter that initialises nothing: its argument is dropped and,
    // because slots are positional, every later argument lands in the wrong slot.
    for param in &ctor.params {
        if param_to_props.contains_key(&param.name) {
            continue;
        }
        errors.push(Diagnostic::error(
            format!(
                "Constructor parameter '{}' does not initialise any property. Constructor \
                 arguments are spliced into property slots positionally, so an unused \
                 parameter drops its own argument and shifts every later one into the wrong \
                 property's slot. Assign it (this.{} = {}) or remove the parameter.",
                param.name, param.name, param.name
            ),
            Some(ctor.source_location.clone()),
        ));
    }

    // (e) Order. Only meaningful once (a)-(d) hold, otherwise the positions
    // being compared are themselves the thing that is broken.
    if errors.len() != before {
        return;
    }
    let mut slot = 0usize;
    for prop in &contract.properties {
        let params = prop_to_params.get(&prop.name);
        let single = params.filter(|p| p.len() == 1).map(|p| p.iter().next().unwrap());
        if prop.initializer.is_some() && single.is_none() {
            continue; // initializer survives: not a deploy-time property
        }
        if let Some(param) = single {
            let declared = param_index[param.as_str()];
            if declared != slot {
                let abi_name = ctor
                    .params
                    .get(slot)
                    .map(|p| p.name.as_str())
                    .unwrap_or("?");
                errors.push(Diagnostic::error(
                    format!(
                        "Property '{}' occupies deploy-time slot {}, but the constructor \
                         parameter that initialises it ('{}') is declared at position {}. \
                         Constructor arguments are spliced positionally, so the deployed \
                         script would carry argument {} — advertised by the ABI as parameter \
                         '{}' — in this property's slot. Declare the parameters in the same \
                         order as the properties they initialise.",
                        prop.name, slot, param, declared, slot, abi_name
                    ),
                    Some(ctor.source_location.clone()),
                ));
            }
        }
        slot += 1;
    }
}

fn is_super_call(stmt: &Statement) -> bool {
    if let Statement::ExpressionStatement { expression, .. } = stmt {
        if let Expression::CallExpr { callee, .. } = expression {
            if let Expression::Identifier { name, .. } = callee.as_ref() {
                return name == "super";
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Method validation
// ---------------------------------------------------------------------------

fn validate_methods(contract: &ContractNode, errors: &mut Vec<Diagnostic>, warnings: &mut Vec<Diagnostic>) {
    // A contract with no public methods has no spending entry points and
    // compiles to an empty script — never what the author meant (usually a
    // missing `public` modifier; methods default to private).
    if !contract.methods.iter().any(|m| m.visibility == Visibility::Public) {
        errors.push(Diagnostic::error(
            format!(
                "Contract '{}' has no public methods — no spending entry points; add 'public' to at least one method",
                contract.name
            ),
            None,
        ));
    }

    for method in &contract.methods {
        validate_method(method, contract, errors);

        // V24, V25: Warn when StatefulSmartContract public method calls checkPreimage or getStateScript explicitly
        if contract.parent_class == "StatefulSmartContract" && method.visibility == Visibility::Public {
            warn_manual_preimage_usage(method, warnings);
        }

        // #131: warn when a public method gates on extractLocktime but never
        // asserts the spending tx is non-final (extractSequence !== 0xffffffff).
        // Advisory only.
        if method.visibility == Visibility::Public {
            warn_locktime_without_sequence_guard(method, contract, warnings);
        }
    }
}

fn validate_method(method: &MethodNode, contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    // All params must have type annotations
    for param in &method.params {
        if let TypeNode::Custom(ref name) = param.param_type {
            if name == "unknown" {
                errors.push(Diagnostic::error(format!(
                    "Parameter '{}' in method '{}' must have a type annotation",
                    param.name, method.name
                ), Some(method.source_location.clone())));
            } else if name != "StatefulContext" {
                // N-325: see the constructor check above.
                errors.push(Diagnostic::error(format!(
                    "Type '{}' of parameter '{}' in method '{}' is not a Rúnar type",
                    name, param.name, method.name
                ), Some(method.source_location.clone())));
            }
        }
        if matches!(param.param_type, TypeNode::FixedArray { .. }) {
            errors.push(Diagnostic::error(
                format!(
                    "Parameter '{}' in method '{}' cannot be a FixedArray. Arrays are only allowed as contract properties.",
                    param.name, method.name
                ),
                Some(method.source_location.clone()),
            ));
        }
    }

    validate_no_output_intrinsic_in_ternary_arm(method, contract, errors);

    // `return` is a PRIVATE-helper construct only (NEW-012).
    if method.visibility == Visibility::Public {
        reject_return_in_public_method(method, errors);
    }

    // Public methods must end with an assert() call (unless StatefulSmartContract,
    // where the compiler auto-injects the final assert)
    if method.visibility == Visibility::Public && contract.parent_class == "SmartContract" {
        if !ends_with_assert(&method.body) {
            errors.push(Diagnostic::error(format!(
                "Public method '{}' must end with an assert() call",
                method.name
            ), Some(method.source_location.clone())));
        }
    }

    // UnsafeSmartContract public methods must end with either an assert() call
    // or a terminal asm({..., out_arity: 1}) — either way the script has to
    // leave a truthy value on the stack.
    if method.visibility == Visibility::Public && contract.parent_class == "UnsafeSmartContract" {
        if !ends_with_assert(&method.body) && !ends_with_terminal_asm(&method.body) {
            errors.push(Diagnostic::error(format!(
                "public method '{}' must end with an assert() call or a terminal asm({{...}}) with out_arity 1",
                method.name
            ), Some(method.source_location.clone())));
        }
    }

    // Gate asm({...}) calls on UnsafeSmartContract and check the structural args.
    validate_asm_usage(method, contract, errors);

    // readonly properties may only be assigned in the constructor.
    check_readonly_writes(method, contract, errors);

    // Validate all statements in method body
    for stmt in &method.body {
        validate_statement(stmt, contract, errors);
    }
}

// ---------------------------------------------------------------------------
// Readonly property writes
// ---------------------------------------------------------------------------

/// Resolve the contract property an assignment target writes to, if any.
/// Unwraps `IndexAccess` chains so `this.grid[i][j] = v` resolves to `grid`.
fn written_property(target: &Expression) -> Option<&str> {
    let mut node = target;
    while let Expression::IndexAccess { object, .. } = node {
        node = object.as_ref();
    }
    match node {
        Expression::PropertyAccess { property, .. } => Some(property.as_str()),
        _ => None,
    }
}

/// `spec/semantics.md`:
///   `<this.p = e, env, sigma> ==> ERROR: cannot assign to readonly property`
///
/// The constructor is exempt — that is where every contract initialises its
/// readonly properties — so this runs per METHOD only (`validate_constructor`
/// never calls in here).
///
/// Three AST shapes reach `update_prop` in ANF lowering and are all covered:
/// `this.p = e`, `this.p++` / `this.p--`, and `this.arr[i] = e`.
fn check_readonly_writes(
    method: &MethodNode,
    contract: &ContractNode,
    errors: &mut Vec<Diagnostic>,
) {
    let readonly: HashSet<&str> = contract
        .properties
        .iter()
        .filter(|p| p.readonly)
        .map(|p| p.name.as_str())
        .collect();
    if readonly.is_empty() {
        return;
    }

    let mut hits: Vec<(String, SourceLocation)> = Vec::new();

    fn visit_expr(
        expr: &Expression,
        loc: &SourceLocation,
        readonly: &HashSet<&str>,
        hits: &mut Vec<(String, SourceLocation)>,
    ) {
        walk_expression(expr, &mut |e| {
            let operand = match e {
                Expression::IncrementExpr { operand, .. } => operand.as_ref(),
                Expression::DecrementExpr { operand, .. } => operand.as_ref(),
                _ => return,
            };
            if let Some(name) = written_property(operand) {
                if readonly.contains(name) {
                    hits.push((name.to_string(), loc.clone()));
                }
            }
        });
    }

    fn visit_statements(
        stmts: &[Statement],
        readonly: &HashSet<&str>,
        hits: &mut Vec<(String, SourceLocation)>,
    ) {
        for stmt in stmts {
            match stmt {
                Statement::Assignment {
                    target,
                    value,
                    source_location,
                } => {
                    if let Some(name) = written_property(target) {
                        if readonly.contains(name) {
                            hits.push((name.to_string(), source_location.clone()));
                        }
                    }
                    visit_expr(target, source_location, readonly, hits);
                    visit_expr(value, source_location, readonly, hits);
                }
                Statement::VariableDecl {
                    init,
                    source_location,
                    ..
                } => visit_expr(init, source_location, readonly, hits),
                Statement::ExpressionStatement {
                    expression,
                    source_location,
                } => visit_expr(expression, source_location, readonly, hits),
                Statement::ReturnStatement {
                    value,
                    source_location,
                } => {
                    if let Some(v) = value {
                        visit_expr(v, source_location, readonly, hits);
                    }
                }
                Statement::IfStatement {
                    condition,
                    then_branch,
                    else_branch,
                    source_location,
                } => {
                    visit_expr(condition, source_location, readonly, hits);
                    visit_statements(then_branch, readonly, hits);
                    if let Some(else_body) = else_branch {
                        visit_statements(else_body, readonly, hits);
                    }
                }
                Statement::ForStatement {
                    init,
                    condition,
                    update,
                    body,
                    source_location,
                } => {
                    visit_statements(std::slice::from_ref(init.as_ref()), readonly, hits);
                    visit_statements(std::slice::from_ref(update.as_ref()), readonly, hits);
                    visit_expr(condition, source_location, readonly, hits);
                    visit_statements(body, readonly, hits);
                }
            }
        }
    }

    visit_statements(&method.body, &readonly, &mut hits);

    for (name, loc) in hits {
        errors.push(Diagnostic::error(
            format!(
                "cannot assign to readonly property '{}' in method '{}'. readonly properties may only be assigned in the constructor.",
                name, method.name
            ),
            Some(loc),
        ));
    }
}


// ---------------------------------------------------------------------------
// Writes to compiler-injected parameters
// ---------------------------------------------------------------------------

/// F-0171: `name` is a parameter a compiler pass injects into a method and
/// reads back itself. `txPreimage` is one only in a StatefulSmartContract: a
/// stateless contract declares its own.
pub(crate) fn is_injected_param_name(name: &str, stateful: bool) -> bool {
    match name {
        "_changePKH" | "_changeAmount" | "_newAmount" | "_serialisedOutputs" => true,
        "txPreimage" => stateful,
        _ => match name.strip_prefix("_prevOutScript_") {
            Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
            None => false,
        },
    }
}

/// F-0171 (CL-BUG-059): refuse a write (`=`, `op=`, `++`, `--`) to a
/// parameter the compiler injects into a method, in the constructor and in
/// every method.
///
/// The readonly rule only knows DECLARED properties, and `txPreimage` is not
/// one, so `this.txPreimage = fake` lowered to `update_prop txPreimage` and
/// every later read of the parameter saw `fake` -- including the
/// auto-injected state-continuation check, which then compared the outputs
/// against a preimage the spender chose rather than the one checkPreimage
/// verified.
///
/// The target is resolved through any `IndexAccess` chain to an `Identifier`
/// (a bare write) or a `PropertyAccess` (`this.<name>`). A name the contract
/// declares as a property is left to the rules that refuse declaring it.
fn check_injected_param_writes(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    struct Ctx<'a> {
        stateful: bool,
        declared: HashSet<&'a str>,
        hits: Vec<(String, SourceLocation)>,
    }

    fn injected_target(ctx: &Ctx, target: &Expression) -> Option<String> {
        let mut node = target;
        while let Expression::IndexAccess { object, .. } = node {
            node = object.as_ref();
        }
        let name = match node {
            Expression::Identifier { name, .. } => name.as_str(),
            Expression::PropertyAccess { property, .. } => property.as_str(),
            _ => return None,
        };
        if ctx.declared.contains(name) || !is_injected_param_name(name, ctx.stateful) {
            return None;
        }
        Some(name.to_string())
    }

    fn visit_expr(ctx: &mut Ctx, expr: &Expression, loc: &SourceLocation) {
        let mut found: Vec<String> = Vec::new();
        walk_expression(expr, &mut |e| {
            let operand = match e {
                Expression::IncrementExpr { operand, .. } => operand.as_ref(),
                Expression::DecrementExpr { operand, .. } => operand.as_ref(),
                _ => return,
            };
            if let Some(name) = injected_target(ctx, operand) {
                found.push(name);
            }
        });
        for name in found {
            ctx.hits.push((name, loc.clone()));
        }
    }

    fn visit_statements(ctx: &mut Ctx, stmts: &[Statement]) {
        for stmt in stmts {
            match stmt {
                Statement::Assignment {
                    target,
                    value,
                    source_location,
                } => {
                    if let Some(name) = injected_target(ctx, target) {
                        ctx.hits.push((name, source_location.clone()));
                    }
                    visit_expr(ctx, target, source_location);
                    visit_expr(ctx, value, source_location);
                }
                Statement::VariableDecl {
                    init,
                    source_location,
                    ..
                } => visit_expr(ctx, init, source_location),
                Statement::ExpressionStatement {
                    expression,
                    source_location,
                } => visit_expr(ctx, expression, source_location),
                Statement::ReturnStatement {
                    value,
                    source_location,
                } => {
                    if let Some(v) = value {
                        visit_expr(ctx, v, source_location);
                    }
                }
                Statement::IfStatement {
                    condition,
                    then_branch,
                    else_branch,
                    source_location,
                } => {
                    visit_expr(ctx, condition, source_location);
                    visit_statements(ctx, then_branch);
                    if let Some(else_body) = else_branch {
                        visit_statements(ctx, else_body);
                    }
                }
                Statement::ForStatement {
                    init,
                    condition,
                    update,
                    body,
                    source_location,
                } => {
                    visit_statements(ctx, std::slice::from_ref(init.as_ref()));
                    visit_statements(ctx, std::slice::from_ref(update.as_ref()));
                    visit_expr(ctx, condition, source_location);
                    visit_statements(ctx, body);
                }
            }
        }
    }

    let mut ctx = Ctx {
        stateful: contract.parent_class == "StatefulSmartContract",
        declared: contract.properties.iter().map(|p| p.name.as_str()).collect(),
        hits: Vec::new(),
    };
    visit_statements(&mut ctx, &contract.constructor.body);
    for method in &contract.methods {
        visit_statements(&mut ctx, &method.body);
    }

    for (name, loc) in ctx.hits {
        // One sentence, shared verbatim by all seven tiers.
        errors.push(Diagnostic::error(
            format!("cannot assign to compiler-injected parameter '{}'; it is read-only", name),
            Some(loc),
        ));
    }
}

/// Enforces `spec/grammar.md:161` ("Public methods MUST return `void`") and
/// `:162` ("Public methods MUST end with an `assert(...)` call as their final
/// statement").
///
/// `spec/semantics.md` gives `return` no early-exit meaning at all: §4.6 defines
/// it ONLY as "the value of this method is v" (the private-helper inlining
/// semantics), while §4.7 sequences statements UNCONDITIONALLY — there is no
/// rule under which the statements after a `return` are skipped.
///
/// Lowering it as if it were the tail of an inlined helper produced two
/// different broken scripts (NEW-012):
///
///   - `return;`      the enclosing branch had no result to contribute, so its
///                    arm yielded OP_0 and the whole script evaluated FALSE —
///                    an unspendable UTXO from source that compiled clean.
///   - `return expr;` the returned value became the branch result and hence the
///                    script's final truthiness, so any truthy expr spent the
///                    contract WITHOUT reaching the guarding assert. Fail-OPEN.
///
/// The Java tier has always rejected the valued form; this brings the rule to
/// every tier and covers the bare form too.
fn reject_return_in_public_method(method: &MethodNode, errors: &mut Vec<Diagnostic>) {
    let mut found: Vec<SourceLocation> = Vec::new();
    collect_return_statements(&method.body, &mut found);
    for loc in found {
        errors.push(Diagnostic::error(
            format!(
                "public method '{}' must not use `return`: public methods are spending \
                 entry points, they return void (spec/grammar.md:161) and must end with \
                 an assert() that encodes the spending condition (spec/grammar.md:162). \
                 Rúnar has no early exit — restructure the guard as an if/else, or move \
                 the logic into a private helper, where `return` is allowed.",
                method.name
            ),
            Some(loc),
        ));
    }
}

/// Collects every `return` in `body`, at any nesting depth (if/else arms, loop
/// bodies).
fn collect_return_statements(body: &[Statement], out: &mut Vec<SourceLocation>) {
    for stmt in body {
        match stmt {
            Statement::ReturnStatement { source_location, .. } => {
                out.push(source_location.clone());
            }
            Statement::IfStatement { then_branch, else_branch, .. } => {
                collect_return_statements(then_branch, out);
                if let Some(else_body) = else_branch {
                    collect_return_statements(else_body, out);
                }
            }
            Statement::ForStatement { body, .. } => collect_return_statements(body, out),
            _ => {}
        }
    }
}

/// Reports whether `expr` is a call to the `asm` compiler intrinsic.
fn is_asm_call(expr: &Expression) -> bool {
    if let Expression::CallExpr { callee, .. } = expr {
        if let Expression::Identifier { name, .. } = callee.as_ref() {
            return name == "asm";
        }
    }
    false
}

/// Reports whether the last statement of `body` is an asm({...}) call with the
/// parser-normalised positional args (body, in_arity, out_arity) and an
/// out_arity literal equal to 1.
///
/// If/else branches that both terminate in a terminal asm (or assert) also
/// count, mirroring the asserts-on-both-branches rule.
fn ends_with_terminal_asm(body: &[Statement]) -> bool {
    if body.is_empty() {
        return false;
    }
    let last = &body[body.len() - 1];

    if let Statement::ExpressionStatement { expression, .. } = last {
        if !is_asm_call(expression) {
            return false;
        }
        if let Expression::CallExpr { args, .. } = expression {
            // The parser always rewrites asm({...}) into positional
            // (body, in_arity, out_arity).
            if args.len() == 3 {
                if let Expression::BigIntLiteral { value } = &args[2] {
                    use num_traits::One;
                    return value.is_one();
                }
            }
        }
        return false;
    }

    if let Statement::IfStatement {
        then_branch,
        else_branch,
        ..
    } = last
    {
        let then_ends = ends_with_terminal_asm(then_branch) || ends_with_assert(then_branch);
        let else_ends = else_branch
            .as_ref()
            .map_or(false, |e| ends_with_terminal_asm(e) || ends_with_assert(e));
        return then_ends && else_ends;
    }

    false
}

/// Walks a method body and validates every asm({...}) call:
///
///   - Reject any asm() outside an UnsafeSmartContract.
///   - Confirm the parser-normalised arg shape: (body, in_arity, out_arity)
///     where body is a ByteString literal with even-length hex and the arities
///     are non-negative bigint literals.
///   - Expression-form asm<T>({...}) must have out_arity 1.
///
/// The parser already pushes most hex diagnostics; this pass is the back-stop
/// that runs even when the parser shape is well-formed and is the only layer
/// that knows about the contract's parentClass.
fn validate_asm_usage(
    method: &MethodNode,
    contract: &ContractNode,
    errors: &mut Vec<Diagnostic>,
) {
    walk_expressions_in_body(&method.body, &mut |expr| {
        if !is_asm_call(expr) {
            return;
        }
        let (args, asm_return_type) = match expr {
            Expression::CallExpr {
                args,
                asm_return_type,
                ..
            } => (args, asm_return_type),
            _ => return,
        };

        if contract.parent_class != "UnsafeSmartContract" {
            errors.push(Diagnostic::error(format!(
                "'asm' is only available in contracts extending UnsafeSmartContract; got {}. Move the call into a class that extends UnsafeSmartContract (and import {{ UnsafeSmartContract }} from 'runar-lang').",
                contract.parent_class
            ), None));
            return;
        }

        if args.len() != 3 {
            errors.push(Diagnostic::error(
                "asm() expects exactly one object-literal argument { body, in_arity?, out_arity? }",
                None,
            ));
            return;
        }

        match &args[0] {
            Expression::ByteStringLiteral { value, .. } => {
                if value.is_empty() {
                    errors.push(Diagnostic::error(
                        "asm() body must be a non-empty hex string literal",
                        None,
                    ));
                } else if value.len() % 2 != 0 {
                    errors.push(Diagnostic::error(format!(
                        "asm() body has odd hex length ({}); each opcode byte requires two hex characters",
                        value.len()
                    ), None));
                } else if !is_hex_string(value) {
                    errors.push(Diagnostic::error(
                        "asm() body contains non-hex characters; only 0-9, a-f, A-F are allowed",
                        None,
                    ));
                }
            }
            _ => {
                errors.push(Diagnostic::error(
                    "asm() body must be a hex string literal",
                    None,
                ));
                return;
            }
        }

        use num_traits::{Signed, ToPrimitive};
        match &args[1] {
            Expression::BigIntLiteral { value } if !value.is_negative() => {}
            _ => errors.push(Diagnostic::error(
                "asm() in_arity must be a non-negative integer literal",
                None,
            )),
        }

        let out_arity_val: Option<i128> = match &args[2] {
            Expression::BigIntLiteral { value } if !value.is_negative() => value.to_i128(),
            _ => {
                errors.push(Diagnostic::error(
                    "asm() out_arity must be a non-negative integer literal",
                    None,
                ));
                None
            }
        };

        // Expression-form asm<T>({...}) returns a value that flows into a
        // let-binding — exactly ONE stack value, so out_arity must be 1.
        if let (Some(ret), Some(out)) = (asm_return_type.as_deref(), out_arity_val) {
            if out != 1 {
                errors.push(Diagnostic::error(format!(
                    "Expression-form asm<{}>() must have out_arity 1 (got {}); only a single stack value can be bound to the result variable.",
                    ret, out
                ), None));
            }
        }
    });
}

/// Reports whether `s` contains only hex digits (0-9, a-f, A-F).
fn is_hex_string(s: &str) -> bool {
    s.chars().all(|c| c.is_ascii_hexdigit())
}

fn ends_with_assert(body: &[Statement]) -> bool {
    if body.is_empty() {
        return false;
    }

    let last = &body[body.len() - 1];

    // Direct assert() call as expression statement
    if let Statement::ExpressionStatement { expression, .. } = last {
        if is_assert_call(expression) {
            return true;
        }
    }

    // If/else where both branches end with assert
    if let Statement::IfStatement {
        then_branch,
        else_branch,
        ..
    } = last
    {
        let then_ends = ends_with_assert(then_branch);
        let else_ends = else_branch
            .as_ref()
            .map_or(false, |e| ends_with_assert(e));
        return then_ends && else_ends;
    }

    false
}

fn is_assert_call(expr: &Expression) -> bool {
    if let Expression::CallExpr { callee, .. } = expr {
        if let Expression::Identifier { name, .. } = callee.as_ref() {
            return name == "assert";
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Statement validation
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// R-127 -- output intrinsics inside a loop body
// ---------------------------------------------------------------------------

/// The three intrinsics that register an output ref.
const OUTPUT_INTRINSIC_NAMES: [&str; 3] = ["addOutput", "addRawOutput", "addDataOutput"];

/// Build the R-127 rejection. Shared verbatim with the other six tiers and
/// with the pass-4 backstop in `anf_lower::lower_for_statement` (N-006).
pub(crate) fn loop_output_intrinsic_msg(intrinsic: &str, via: Option<&str>) -> String {
    let via_clause = match via {
        Some(v) => format!(" (reached through private method '{}')", v),
        None => String::new(),
    };
    format!(
        "Output intrinsic '{}'{} cannot be called inside a loop body. A loop body lowers into \
         its own scope whose declared outputs never reach the method's output list, so the \
         continuation hash would commit to fewer outputs than the transaction actually creates: \
         the spend is rejected by every shipped SDK and any successor it produces is unspendable. \
         Move the call out of the loop.",
        intrinsic, via_clause
    )
}

/// Build the N-049 rejection. Shared verbatim with the other six tiers (TS
/// reference: `ternaryOutputIntrinsicDiagnostic` in 02-validate.ts) and with the
/// pass-4 backstop in `anf_lower::lower_ternary_expr`.
pub(crate) fn ternary_output_intrinsic_msg(intrinsic: &str, via: Option<&str>) -> String {
    let via_clause = match via {
        Some(v) => format!(" (reached through private method '{}')", v),
        None => String::new(),
    };
    format!(
        "Output intrinsic '{}'{} cannot be called inside a conditional (ternary) expression arm. \
         A ternary arm lowers into its own scope whose declared outputs never reach the method's \
         output list, so the continuation hash would commit to fewer outputs than the transaction \
         actually creates: a spender can drop the output and the honest spend is rejected. \
         Use an if/else statement instead.",
        intrinsic, via_clause
    )
}

/// Reject an output intrinsic in either arm of a ternary expression (N-049).
///
/// `anf_lower::lower_ternary_expr` lowers each arm into a sub-context whose
/// output refs are dropped -- unlike the if-statement lowering, which merges
/// each arm's refs into the parent -- so the continuation hash would omit the
/// arm's output (EXT-2 TernaryToll: a spend dropping the payout was accepted on
/// every tier). Private helpers are followed because they are inlined into the
/// arm. A ternary that only selects values is untouched.
fn validate_no_output_intrinsic_in_ternary_arm(
    method: &MethodNode,
    contract: &ContractNode,
    errors: &mut Vec<Diagnostic>,
) {
    for stmt in &method.body {
        let loc = statement_location(stmt);
        walk_expressions_in_statement(stmt, &mut |e| {
            if let Expression::TernaryExpr { consequent, alternate, .. } = e {
                for arm in [consequent.as_ref(), alternate.as_ref()] {
                    let mut seen: Vec<String> = Vec::new();
                    if let Some((intrinsic, via, _)) =
                        find_output_intrinsic_in_expr(arm, loc, contract, &mut seen)
                    {
                        errors.push(Diagnostic::error(
                            ternary_output_intrinsic_msg(&intrinsic, via.as_deref()),
                            Some(loc.clone()),
                        ));
                        break;
                    }
                }
            }
        });
    }
}

fn statement_location(stmt: &Statement) -> &SourceLocation {
    match stmt {
        Statement::ExpressionStatement { source_location, .. }
        | Statement::VariableDecl { source_location, .. }
        | Statement::Assignment { source_location, .. }
        | Statement::ReturnStatement { source_location, .. }
        | Statement::IfStatement { source_location, .. }
        | Statement::ForStatement { source_location, .. } => source_location,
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
///     emitted none.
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
fn validate_no_output_intrinsic_in_loop(
    body: &[Statement],
    loop_loc: &SourceLocation,
    contract: &ContractNode,
    errors: &mut Vec<Diagnostic>,
) {
    let mut seen: Vec<String> = Vec::new();
    if let Some((intrinsic, via, loc)) = find_output_intrinsic(body, contract, &mut seen) {
        errors.push(Diagnostic::error(
            loop_output_intrinsic_msg(&intrinsic, via.as_deref()),
            Some(loc.unwrap_or_else(|| loop_loc.clone())),
        ));
    }
}

type IntrinsicSite = (String, Option<String>, Option<SourceLocation>);

/// The property/function name a call names, if any.
fn callee_property(expr: &Expression) -> Option<&str> {
    match expr {
        Expression::CallExpr { callee, .. } => match callee.as_ref() {
            Expression::PropertyAccess { property, .. } => Some(property.as_str()),
            Expression::MemberExpr { property, .. } => Some(property.as_str()),
            Expression::Identifier { name, .. } => Some(name.as_str()),
            _ => None,
        },
        _ => None,
    }
}

/// First output intrinsic reachable from `stmts`, following calls to private
/// methods: a public method that delegates `addOutput` to a private helper has
/// that helper INLINED at ANF time, so a helper called in a loop lands its
/// outputs in the loop's sub-context exactly as a direct call would.
fn find_output_intrinsic(
    stmts: &[Statement],
    contract: &ContractNode,
    seen: &mut Vec<String>,
) -> Option<IntrinsicSite> {
    for stmt in stmts {
        if let Some(found) = find_output_intrinsic_in_statement(stmt, contract, seen) {
            return Some(found);
        }
    }
    None
}

fn find_output_intrinsic_in_statement(
    stmt: &Statement,
    contract: &ContractNode,
    seen: &mut Vec<String>,
) -> Option<IntrinsicSite> {
    match stmt {
        Statement::ExpressionStatement { expression, source_location } => {
            find_output_intrinsic_in_expr(expression, source_location, contract, seen)
        }
        Statement::VariableDecl { init, source_location, .. } => {
            find_output_intrinsic_in_expr(init, source_location, contract, seen)
        }
        Statement::Assignment { value, source_location, .. } => {
            find_output_intrinsic_in_expr(value, source_location, contract, seen)
        }
        Statement::ReturnStatement { value, source_location } => value
            .as_ref()
            .and_then(|v| find_output_intrinsic_in_expr(v, source_location, contract, seen)),
        Statement::IfStatement { condition, then_branch, else_branch, source_location } => {
            if let Some(found) =
                find_output_intrinsic_in_expr(condition, source_location, contract, seen)
            {
                return Some(found);
            }
            if let Some(found) = find_output_intrinsic(then_branch, contract, seen) {
                return Some(found);
            }
            else_branch
                .as_ref()
                .and_then(|e| find_output_intrinsic(e, contract, seen))
        }
        Statement::ForStatement { init, condition, update, body, source_location } => {
            if let Some(found) = find_output_intrinsic_in_statement(init, contract, seen) {
                return Some(found);
            }
            if let Some(found) =
                find_output_intrinsic_in_expr(condition, source_location, contract, seen)
            {
                return Some(found);
            }
            if let Some(found) = find_output_intrinsic_in_statement(update, contract, seen) {
                return Some(found);
            }
            find_output_intrinsic(body, contract, seen)
        }
    }
}

fn find_output_intrinsic_in_expr(
    expr: &Expression,
    loc: &SourceLocation,
    contract: &ContractNode,
    seen: &mut Vec<String>,
) -> Option<IntrinsicSite> {
    if let Some(name) = callee_property(expr) {
        if OUTPUT_INTRINSIC_NAMES.contains(&name) {
            return Some((name.to_string(), None, Some(loc.clone())));
        }
        let is_private_helper = contract
            .methods
            .iter()
            .any(|m| m.name == name && m.visibility == Visibility::Private);
        if is_private_helper && !seen.iter().any(|s| s == name) {
            seen.push(name.to_string());
            let helper_body: Vec<Statement> = contract
                .methods
                .iter()
                .find(|m| m.name == name)
                .map(|m| m.body.clone())
                .unwrap_or_default();
            if let Some((intrinsic, _, _)) = find_output_intrinsic(&helper_body, contract, seen) {
                return Some((intrinsic, Some(name.to_string()), Some(loc.clone())));
            }
        }
    }
    for child in sub_expressions(expr) {
        if let Some(found) = find_output_intrinsic_in_expr(child, loc, contract, seen) {
            return Some(found);
        }
    }
    None
}

/// Direct sub-expressions of `expr`, for the intrinsic search above. An
/// intrinsic can sit inside an argument list or an operand, not only as a bare
/// expression statement.
fn sub_expressions(expr: &Expression) -> Vec<&Expression> {
    match expr {
        Expression::CallExpr { args, .. } => args.iter().collect(),
        Expression::BinaryExpr { left, right, .. } => vec![left.as_ref(), right.as_ref()],
        // F-0177: a `++`/`--` operand can hide a call (`this.arr[this.h()]++`).
        Expression::UnaryExpr { operand, .. }
        | Expression::IncrementExpr { operand, .. }
        | Expression::DecrementExpr { operand, .. } => vec![operand.as_ref()],
        Expression::TernaryExpr { condition, consequent, alternate } => {
            vec![condition.as_ref(), consequent.as_ref(), alternate.as_ref()]
        }
        Expression::IndexAccess { object, index } => vec![object.as_ref(), index.as_ref()],
        Expression::ArrayLiteral { elements } => elements.iter().collect(),
        _ => Vec::new(),
    }
}

/// N-002 (F-013's rule, shared verbatim by all seven tiers): only a FixedArray
/// property is index-writable. Any other index target (a ByteString property,
/// a local, a parameter, a member-chained root) is left alone by
/// expand_fixed_arrays and ANF lowering lowers it as a READ, dropping the write
/// -- a deployable script whose state never changes. Reject it here with a
/// location instead.
fn validate_index_assignment_target(
    target: &Expression,
    loc: &SourceLocation,
    contract: &ContractNode,
    errors: &mut Vec<Diagnostic>,
) {
    if !matches!(target, Expression::IndexAccess { .. }) {
        return;
    }
    let mut root = target;
    while let Expression::IndexAccess { object, .. } = root {
        root = object.as_ref();
    }
    let is_fixed_array_prop = match root {
        Expression::PropertyAccess { property, .. } => contract
            .properties
            .iter()
            .any(|p| &p.name == property && matches!(p.prop_type, TypeNode::FixedArray { .. })),
        _ => false,
    };
    if !is_fixed_array_prop {
        errors.push(Diagnostic::error(
            "index assignment is only supported on FixedArray contract properties; \
             the target here is not a FixedArray property",
            Some(loc.clone()),
        ));
    }
}

/// A comparison whose result is lost when `e` is a statement, also under `!`,
/// in `&&` / `||`, in a ternary arm or returned by a method that `e` calls
/// (F-0717). A call to a boolean built-in counts too. Calls are ignored without
/// `contract`.
fn drops_comparison(e: &Expression, contract: Option<&ContractNode>, seen: &mut HashSet<String>) -> bool {
    match e {
        Expression::BinaryExpr { op: BinaryOp::And | BinaryOp::Or, left, right, .. } => {
            drops_comparison(left, contract, seen) || drops_comparison(right, contract, seen)
        }
        Expression::BinaryExpr { op, .. } => matches!(op, BinaryOp::StrictEq | BinaryOp::StrictNe | BinaryOp::Lt
            | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge),
        Expression::UnaryExpr { op: UnaryOp::Not, operand, .. } => drops_comparison(operand, contract, seen),
        Expression::TernaryExpr { consequent, alternate, .. } => {
            drops_comparison(consequent, contract, seen) || drops_comparison(alternate, contract, seen)
        }
        Expression::CallExpr { .. } => {
            let Some(node) = contract else { return false };
            if builtin_result(e) == Some("boolean") {
                return true;
            }
            let Some(method) = node.methods.iter().find(|m| Some(m.name.as_str()) == called_name(e)) else {
                return false;
            };
            seen.insert(method.name.clone()) && returns_comparison(&method.body, node, seen)
        }
        _ => false,
    }
}

/// The name in `this.m(...)` or `m(...)`.
fn called_name(e: &Expression) -> Option<&str> {
    let Expression::CallExpr { callee, .. } = e else { return None };
    match callee.as_ref() {
        Expression::PropertyAccess { property, .. } => Some(property),
        Expression::MemberExpr { object, property }
            if matches!(object.as_ref(), Expression::Identifier { name, .. } if name == "this") => Some(property),
        Expression::Identifier { name, .. } => Some(name),
        _ => None,
    }
}

fn returns_comparison(body: &[Statement], contract: &ContractNode, seen: &mut HashSet<String>) -> bool {
    body.iter().any(|s| match s {
        Statement::ReturnStatement { value: Some(v), .. } => drops_comparison(v, Some(contract), seen),
        Statement::IfStatement { then_branch, else_branch, .. } => {
            returns_comparison(then_branch, contract, seen)
                || else_branch.as_ref().is_some_and(|b| returns_comparison(b, contract, seen))
        }
        Statement::ForStatement { body, .. } => returns_comparison(body, contract, seen),
        _ => false,
    })
}

/// `Some("boolean")` or `Some("value")` for a built-in call whose result is all
/// it is good for (F-0717). The named ones return a value but also fail the
/// script for some arguments, so a statement still checks something. So do the
/// curve, field and Merkle ones.
fn builtin_result(e: &Expression) -> Option<&'static str> {
    let Expression::CallExpr { callee, .. } = e else { return None };
    let Expression::Identifier { name, .. } = callee.as_ref() else { return None };
    match super::typecheck::builtin_return_type(name)? {
        "void" => None,
        // The rule for an unchecked preimage refuses a dropped checkPreimage(...).
        "boolean" => (name != "checkPreimage").then_some("boolean"),
        _ => {
            let asserts = matches!(name.as_str(), "safediv" | "safemod" | "pow" | "sqrt" | "gcd" | "log2" | "sha256Compress"
                | "sha256Finalize" | "blake3Compress" | "reverseBytes" | "extractPrevOutputScript" | "currentBlockHeight")
                || (["ec", "p256", "p384", "bb", "kb", "bn254", "merkleRoot"].iter().any(|p| name.starts_with(p))
                    && name != "ecModReduce");
            (!asserts).then_some("value")
        }
    }
}

/// Only a call, `++` or `--` does something as a statement (F-0717).
fn has_effect(e: &Expression) -> bool {
    matches!(e, Expression::CallExpr { .. } | Expression::IncrementExpr { .. } | Expression::DecrementExpr { .. })
}

/// `a && this.f()`, `c ? this.f() : 0n`: a call that does something behind a
/// condition (F-0717).
fn guards_call(e: &Expression, contract: &ContractNode) -> bool {
    let acts = |x: &Expression| {
        guards_call(x, contract)
            || (has_effect(x) && builtin_result(x).is_none() && !drops_comparison(x, Some(contract), &mut HashSet::new()))
    };
    match e {
        Expression::TernaryExpr { consequent, alternate, .. } => acts(consequent) || acts(alternate),
        Expression::BinaryExpr { op: BinaryOp::And | BinaryOp::Or, right, .. } => acts(right),
        _ => false,
    }
}

/// Refuses a result that nothing reads (F-0717): anything without an effect as
/// a statement, and a comparison or a boolean call in `_ = ` / `let _ = `.
fn check_unread(e: &Expression, loc: &SourceLocation, contract: &ContractNode, is_statement: bool, errors: &mut Vec<Diagnostic>) {
    const UNUSED_VALUE: &str = "expression value has no effect; assert it or remove it";
    let msg = if is_statement && guards_call(e, contract) {
        "a call guarded by '&&', '||' or '? :' is not a statement; use an if statement".to_string()
    } else if drops_comparison(e, Some(contract), &mut HashSet::new()) {
        match called_name(e) {
            Some(name) => format!("result of '{name}' has no effect; did you mean assert({name}(...))?"),
            None if drops_comparison(e, None, &mut HashSet::new()) => {
                "comparison has no effect; did you mean assert(a == b)?".to_string()
            }
            None => UNUSED_VALUE.to_string(),
        }
    } else if is_statement && builtin_result(e) == Some("value") {
        format!("result of '{}' has no effect; use it or remove it", called_name(e).unwrap_or_default())
    } else if is_statement && !has_effect(e) {
        UNUSED_VALUE.to_string()
    } else {
        return;
    };
    errors.push(Diagnostic::error(msg, Some(loc.clone())));
}

/// `_ = e` on .go and `let _ = e` on .rs and .move; the .rs and .move parsers
/// turn `_` into "".
fn is_blank(name: &str, loc: &SourceLocation) -> bool {
    let file = loc.file.to_ascii_lowercase();
    matches!(name, "_" | "") && [".runar.go", ".runar.rs", ".runar.move"].iter().any(|x| file.ends_with(x))
}

fn validate_statement(stmt: &Statement, contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    match stmt {
        Statement::VariableDecl { name, var_type, init, source_location, .. } => {
            if is_blank(name, source_location) {
                check_unread(init, source_location, contract, false, errors);
            }
            if let Some(TypeNode::FixedArray { .. }) = var_type {
                errors.push(Diagnostic::error(
                    format!(
                        "Local variable '{}' cannot be a FixedArray. Arrays are only allowed as contract properties.",
                        name
                    ),
                    None,
                ));
            }
            validate_expression(init, errors);
        }
        Statement::Assignment { target, value, source_location } => {
            if matches!(target, Expression::Identifier { name, .. } if is_blank(name, source_location)) {
                check_unread(value, source_location, contract, false, errors);
            }
            validate_index_assignment_target(target, source_location, contract, errors);
            validate_expression(target, errors);
            validate_expression(value, errors);
        }
        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            validate_expression(condition, errors);
            for s in then_branch {
                validate_statement(s, contract, errors);
            }
            if let Some(else_stmts) = else_branch {
                for s in else_stmts {
                    validate_statement(s, contract, errors);
                }
            }
        }
        Statement::ForStatement {
            condition,
            init,
            update,
            body,
            source_location,
        } => {
            validate_expression(condition, errors);

            // R-029 / CL-BUG-008: constrain the update clause. Nothing used to
            // look at it — not this pass, not the type checker, not lowering —
            // so it was a hole in the language's central rule that only Rúnar
            // builtins and contract methods may be called, and any side effect
            // written there vanished from the emitted script without a
            // diagnostic.
            validate_for_update(init, condition, update, errors);

            // R-127: an output intrinsic in the body never reaches the
            // method's output list, so the continuation would commit to fewer
            // outputs than the transaction creates.
            validate_no_output_intrinsic_in_loop(body, source_location, contract, errors);

            // Check that the loop bound is a compile-time constant. Non-zero
            // starts and countdown loops (`i--` with `>`/`>=`) are supported:
            // the ANF loop node carries an explicit start value and step
            // direction (issue #121), so lowering binds `iterVar = start +
            // i*step` on each unrolled iteration.
            if let Expression::BinaryExpr { right, .. } = condition {
                if !is_compile_time_constant(right) {
                    errors.push(Diagnostic::error(for_loop_bound_diagnostic(right), None));
                }
            }

            validate_for_condition_tests_iterator(init, condition, errors);

            // Validate init
            if let Statement::VariableDecl { init: init_expr, .. } = init.as_ref() {
                validate_expression(init_expr, errors);
            }

            // F-0028: the loop variable is read-only in the body (see
            // loop_var_write.rs).
            if let Statement::VariableDecl { name, .. } = init.as_ref() {
                for loc in super::loop_var_write::find_loop_variable_writes(body, name) {
                    errors.push(Diagnostic::error(
                        super::loop_var_write::loop_variable_read_only_message(name),
                        Some(loc),
                    ));
                }
            }

            // Validate body
            for s in body {
                validate_statement(s, contract, errors);
            }
        }
        Statement::ExpressionStatement { expression, source_location } => {
            check_unread(expression, source_location, contract, true, errors);
            validate_expression(expression, errors);
        }
        Statement::ReturnStatement { value, .. } => {
            if let Some(v) = value {
                validate_expression(v, errors);
            }
        }
    }
}

/// Reject any for-loop whose condition does not test the iterator itself
/// (W4 / PhantomLap).
///
/// The bound check above reads only `condition.right`. Nothing required
/// `condition.left` to BE the iterator, and `extract_loop_shape` ignores left
/// entirely: it computes `count = bound - start`. So
///
/// ```text
/// for (let i = 0n; i + 1n < 2n; i++) { ... }
/// ```
///
/// runs ONCE in the source language and TWICE in the emitted script
/// (count = 2 - 0). The extra lap executes the `else` arm the source can never
/// reach. Measured on `@bsv/sdk` `Spend.validate()` with a vault whose
/// signature check sits in the first lap and whose second lap sets
/// `authorized = true`: the phantom-lap loop ACCEPTED an empty signature, while
/// the semantically identical `i < 1n` rejected it.
///
/// Refusal rather than lowering: evaluating a general condition per iteration
/// means unrolling against a real interpreter at ANF time, a language extension
/// with no golden behind it. The diagnostic text is shared verbatim with the
/// other six tiers.
fn validate_for_condition_tests_iterator(
    init: &Statement,
    condition: &Expression,
    errors: &mut Vec<Diagnostic>,
) {
    let iter = match init {
        Statement::VariableDecl { name, .. } => name.as_str(),
        _ => "",
    };
    if let Expression::BinaryExpr { left, .. } = condition {
        if let Expression::Identifier { name, .. } = left.as_ref() {
            if name == iter {
                return;
            }
        }
    }

    errors.push(Diagnostic::error(
        &format!(
            "For loop condition must compare the loop variable '{iter}' to a compile-time \
             constant (`{iter} < 10n`). The unrolled loop binds the iterator as \
             `start + k*step` and takes its trip count from the bound alone, so a condition \
             whose left-hand side is anything else -- a computed expression, or a different \
             variable -- is not the condition the loop actually evaluates"
        ),
        None,
    ));
}

/// Reject any for-loop update clause the loop model cannot represent
/// (R-029 / CL-BUG-008).
///
/// The ANF `loop` node carries exactly `{ count, iter_var, start, step, body }`
/// and synthesizes the iterator on unrolled iteration `k` as
/// `start + k * step`. There is no slot for an arbitrary update statement, and
/// `extract_loop_step` only ever understood a unit step — everything else was
/// silently coerced to `+1` (or `-1` from the comparison direction) and the
/// clause itself was discarded. That made three distinct failures indis-
/// tinguishable from a correct compile:
///
///   * `for (let i = 0n; i < 5n; undefinedFn())` produced byte-identical
///     output to `i++`. A nonexistent function name raised nothing.
///   * `for (let i = 0n; i < 5n; this.count++)` dropped the state write.
///   * `for (int i = 0; i < 6; i += 2)` unrolled 6 times over 0..5 instead of
///     3 times over 0,2,4 (the Go tier's CL-BUG-128, same family).
///
/// Rejecting is the fix rather than lowering: appending the update's lowering
/// to the loop body would re-emit `i++` as a dead binding on every loop that
/// already compiles correctly, moving bytes across the whole corpus to express
/// nothing.
///
/// The accepted set is every shape the nine frontends actually synthesize:
/// `i++`/`i--`/`++i`/`--i`; the assignment spelling `i = i + 1` / `i = i - 1` /
/// `i = 1 + i` that `i += 1` becomes in the Solidity, Zig and Java parsers; and
/// the effect-free no-op sentinel (a literal or a bare identifier) that the
/// while-shaped parsers synthesize when the source has no continue expression
/// at all -- but only on a loop whose condition does not test its declared
/// iterator (already refused by the condition rule). On a real iterator a
/// no-op update never advances it: `var i = 3; while (i < 5) : (i)` compiled
/// two laps over i = 3, 4 (N-116).
///
/// The advanced variable must be the declared iterator or the identifier the
/// condition tests. Both are needed: the Zig parser only folds
/// `var i = 0; while (i < N) : (i += 1)` into a single ForStatement when the
/// declaration is the immediately preceding statement, so an unfolded loop
/// carries the placeholder `__while_no_init` as its init while the update
/// advances the real `i` named in the condition.
fn validate_for_update(
    init: &Statement,
    condition: &Expression,
    update: &Statement,
    errors: &mut Vec<Diagnostic>,
) {
    // Names the update is allowed to advance: the declared iterator, plus the
    // identifier the condition tests (see the doc comment's Zig case).
    let mut allowed: Vec<&str> = Vec::new();
    if let Statement::VariableDecl { name, .. } = init {
        allowed.push(name.as_str());
    }
    if let Expression::BinaryExpr { left, .. } = condition {
        if let Expression::Identifier { name, .. } = left.as_ref() {
            allowed.push(name.as_str());
        }
    }

    // N-116: the no-op sentinel is tolerated only on a loop the condition rule
    // already refuses (placeholder iterator). On a real iterator it never
    // advances, yet the unrolled loop would still step by one.
    let cond_tests_iter = match (init, condition) {
        (Statement::VariableDecl { name: iter, .. }, Expression::BinaryExpr { left, .. }) => {
            matches!(left.as_ref(), Expression::Identifier { name, .. } if name == iter)
        }
        _ => false,
    };

    if for_update_is_representable(&allowed, update, !cond_tests_iter) {
        return;
    }

    errors.push(Diagnostic::error(
        "For loop update must advance the loop variable by one (`i++`, `i--`, \
         `i = i + 1n`, `i = i - 1n`). The unrolled loop carries only a start value and a \
         unit step, so any other update clause -- a function call, a state mutation, or a \
         non-unit step such as `i += 2` -- cannot be represented and would be discarded",
        None,
    ));
}

/// True when `expr` names one of the identifiers the update is allowed to
/// advance. A property access, an index access or anything else is never
/// accepted: those are the side effects that used to be dropped.
fn is_allowed_loop_var(allowed: &[&str], expr: &Expression) -> bool {
    match expr {
        Expression::Identifier { name, .. } => allowed.iter().any(|a| *a == name.as_str()),
        _ => false,
    }
}

fn is_literal_one(expr: &Expression) -> bool {
    matches!(expr, Expression::BigIntLiteral { value } if *value == num_bigint::BigInt::from(1))
}

fn for_update_is_representable(
    allowed: &[&str],
    update: &Statement,
    accept_no_op_sentinel: bool,
) -> bool {
    match update {
        Statement::ExpressionStatement { expression, .. } => match expression {
            Expression::IncrementExpr { operand, .. }
            | Expression::DecrementExpr { operand, .. } => is_allowed_loop_var(allowed, operand),
            // The no-op sentinel a while-shaped frontend synthesizes when the
            // source carries no continue expression: `zig`'s `while (c) {}`,
            // `move`'s `while (c) {}`, `go`'s `for c {}`. Reading a literal or
            // a bare identifier has no effect, so discarding it loses nothing --
            // on a loop the condition rule already refuses (N-116).
            Expression::BigIntLiteral { .. }
            | Expression::BoolLiteral { .. }
            | Expression::Identifier { .. } => accept_no_op_sentinel,
            _ => false,
        },
        // `i += 1` / `i -= 1` arrive here as `i = i + 1` / `i = i - 1`.
        Statement::Assignment { target, value, .. } => {
            if !is_allowed_loop_var(allowed, target) {
                return false;
            }
            match value {
                Expression::BinaryExpr { op, left, right, .. } => match op {
                    BinaryOp::Add => {
                        (is_allowed_loop_var(allowed, left) && is_literal_one(right))
                            || (is_literal_one(left) && is_allowed_loop_var(allowed, right))
                    }
                    BinaryOp::Sub => is_allowed_loop_var(allowed, left) && is_literal_one(right),
                    _ => false,
                },
                _ => false,
            }
        }
        _ => false,
    }
}

/// The reference (TypeScript) tier's sentence for a for-loop bound that is not
/// an integer literal. The reference's validator trusts a bare identifier (or
/// boolean literal, or a negation of one) as "could be a const" and lets ANF
/// lowering refuse it with the "Cannot determine" sentence; every other
/// non-literal shape (`this.x`, an expression) is refused by its validator with
/// the "must be a compile-time constant" sentence. Both sentences are shared
/// verbatim by all seven tiers (N-026).
fn for_loop_bound_diagnostic(bound: &Expression) -> &'static str {
    let mut e = bound;
    while let Expression::UnaryExpr { op, operand, .. } = e {
        if *op != UnaryOp::Neg {
            break;
        }
        e = operand;
    }
    match e {
        Expression::Identifier { .. } | Expression::BoolLiteral { .. } => {
            "Cannot determine loop bound at compile time. For-loop bounds must be integer literals."
        }
        _ => "For loop bound must be a compile-time constant (literal or const variable)",
    }
}

fn is_compile_time_constant(expr: &Expression) -> bool {
    // Only integer literals (and their negation) can be unrolled into fixed
    // Bitcoin Script by anf-lower. A bare identifier bound (e.g. `const N`) or a
    // runtime member access (`this.x`) is NOT resolvable and must be rejected
    // here with a graceful diagnostic — anf-lower's `extract_loop_shape` would
    // otherwise panic. This mirrors the reference TS compiler's observable
    // behavior: only literal loop bounds compile.
    match expr {
        Expression::BigIntLiteral { .. } => true,
        Expression::UnaryExpr { op, operand, .. } if *op == UnaryOp::Neg => {
            is_compile_time_constant(operand)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Expression validation
// ---------------------------------------------------------------------------

fn validate_expression(expr: &Expression, errors: &mut Vec<Diagnostic>) {
    validate_expression_in(expr, errors, 0);
}

/// `arm_depth` counts the conditional-expression arms (a ternary's consequent
/// or alternate, the right operand of `&&` / `||`) that enclose `expr`
/// (F-0172).
fn validate_expression_in(expr: &Expression, errors: &mut Vec<Diagnostic>, arm_depth: usize) {
    match expr {
        Expression::BinaryExpr { op, left, right, .. } => {
            validate_expression_in(left, errors, arm_depth);
            // F-0172: the right operand of && / || is only evaluated
            // conditionally; the ANF lowering lowers it as a ternary arm.
            let right_depth = if matches!(op, BinaryOp::And | BinaryOp::Or) { arm_depth + 1 } else { arm_depth };
            validate_expression_in(right, errors, right_depth);
        }
        Expression::UnaryExpr { operand, .. } => {
            validate_expression_in(operand, errors, arm_depth);
        }
        Expression::CallExpr { callee, args, .. } => {
            validate_expression_in(callee, errors, arm_depth);
            // assert() message (2nd arg) is a human-readable string, not hex — skip validation
            let is_assert = matches!(callee.as_ref(), Expression::Identifier { name, .. } if name == "assert");
            for (i, arg) in args.iter().enumerate() {
                if is_assert && i >= 1 {
                    continue;
                }
                validate_expression_in(arg, errors, arm_depth);
            }
        }
        Expression::MemberExpr { object, .. } => {
            validate_expression_in(object, errors, arm_depth);
        }
        Expression::TernaryExpr {
            condition,
            consequent,
            alternate,
        } => {
            validate_expression_in(condition, errors, arm_depth);
            validate_expression_in(consequent, errors, arm_depth + 1);
            validate_expression_in(alternate, errors, arm_depth + 1);
        }
        Expression::IndexAccess { object, index } => {
            validate_expression_in(object, errors, arm_depth);
            validate_expression_in(index, errors, arm_depth);
        }
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
            if arm_depth > 0 {
                if let Some(name) = written_local_name(operand) {
                    errors.push(Diagnostic::error(
                        local_write_in_conditional_arm_msg(name),
                        super::typecheck::expr_loc(operand).cloned(),
                    ));
                }
            }
            validate_expression_in(operand, errors, arm_depth);
        }
        Expression::ArrayLiteral { elements } => {
            for elem in elements {
                validate_expression_in(elem, errors, arm_depth);
            }
        }
        // Leaf nodes -- nothing to validate (except ByteStringLiteral)
        Expression::Identifier { .. }
        | Expression::BigIntLiteral { .. }
        | Expression::BoolLiteral { .. }
        | Expression::PropertyAccess { .. } => {}

        Expression::ByteStringLiteral { value, source_location } => {
            if !value.is_empty() {
                // N-436: TS counts UTF-16 code units; value.len() would count UTF-8 bytes.
                let units = value.encode_utf16().count();
                if units % 2 != 0 {
                    errors.push(Diagnostic::error(format!(
                        "ByteString literal '{}' has odd length ({}) \u{2014} hex strings must have an even number of characters",
                        value,
                        units
                    ), source_location.clone()));
                } else if !value.chars().all(|c| c.is_ascii_hexdigit()) {
                    errors.push(Diagnostic::error(format!(
                        "ByteString literal '{}' contains non-hex characters \u{2014} only 0-9, a-f, A-F are allowed",
                        value
                    ), source_location.clone()));
                }
            }
        }
    }
}

/// The local (or parameter) a `++` / `--` operand writes: a bare identifier,
/// or the identifier at the root of an index chain. A property operand
/// (`this.x`, `this.arr[i]`) is not a local write (F-0172).
fn written_local_name(operand: &Expression) -> Option<&str> {
    let mut e = operand;
    while let Expression::IndexAccess { object, .. } = e {
        e = object;
    }
    match e {
        Expression::Identifier { name, .. } => Some(name.as_str()),
        _ => None,
    }
}

/// The F-0172 rejection, shared verbatim with the other six tiers. The ANF
/// lowering lowers a ternary arm (and the right operand of && / ||, which
/// desugars to one) into its own sub-scope and, unlike the if-statement
/// lowering, does not merge a local rebound there back into the enclosing
/// scope. TS reference: `localWriteInConditionalArmDiagnostic` in
/// packages/runar-compiler/src/passes/02-validate.ts.
pub(crate) fn local_write_in_conditional_arm_msg(name: &str) -> String {
    format!(
        "Local variable '{}' cannot be changed by ++/-- inside a conditional (ternary) expression arm \
         or the right operand of && / ||: a write there is not merged back into the enclosing scope, \
         so the code after the expression would not see it. Use an if/else statement instead",
        name
    )
}

// ---------------------------------------------------------------------------
// Recursion detection
// ---------------------------------------------------------------------------

/// Reports recursion and the N-180 call depth; returns true iff
/// `MAX_CALL_DEPTH` was exceeded.
fn check_no_recursion(contract: &ContractNode, errors: &mut Vec<Diagnostic>) -> bool {
    // Build call graph: method name -> set of methods it calls
    let mut call_graph: HashMap<String, HashSet<String>> = HashMap::new();
    let mut method_names: HashSet<String> = HashSet::new();

    for method in &contract.methods {
        method_names.insert(method.name.clone());
        let mut calls = HashSet::new();
        collect_method_calls(&method.body, &mut calls, true);
        call_graph.insert(method.name.clone(), calls);
    }

    // Also add constructor
    {
        let mut calls = HashSet::new();
        collect_method_calls(&contract.constructor.body, &mut calls, true);
        call_graph.insert("constructor".to_string(), calls);
    }

    // N-180: one iterative pass answers, for every method, whether it reaches
    // a cycle and how deep its call chain is, in O(methods + calls). The old
    // per-method DFS restarted for each method (quadratic on a chain) and
    // recursed once per link (a stack overflow at ~8000 links).
    let (reaches_cycle, depth) = analyze_call_graph(contract, &call_graph, &method_names);

    for method in &contract.methods {
        if reaches_cycle.get(&method.name).copied().unwrap_or(false) {
            errors.push(Diagnostic::error(format!(
                "Recursion detected: method '{}' calls itself directly or indirectly. Recursion is not allowed in Rúnar contracts.",
                method.name
            ), Some(method.source_location.clone())));
        }
    }

    // N-180: private methods are inlined at every call site, so the call depth
    // is the inlining depth. Report the first method (declaration order) past it.
    for method in &contract.methods {
        if !reaches_cycle.get(&method.name).copied().unwrap_or(false)
            && depth.get(&method.name).copied().unwrap_or(0) > MAX_CALL_DEPTH
        {
            errors.push(Diagnostic::error(
                call_depth_message(&method.name),
                Some(method.source_location.clone()),
            ));
            return true;
        }
    }
    false
}

/// N-180: for every method, whether it reaches a call cycle, and (when it does
/// not) its call depth: 0 if it calls no contract method, else 1 + the largest
/// call depth among the contract methods it calls. Iterative three-colour DFS
/// with memoisation: O(methods + calls), no recursion. `reaches_cycle` matches
/// what a fresh DFS from each method reports.
fn analyze_call_graph(
    contract: &ContractNode,
    call_graph: &HashMap<String, HashSet<String>>,
    method_names: &HashSet<String>,
) -> (HashMap<String, bool>, HashMap<String, usize>) {
    struct Frame<'a> {
        name: &'a str,
        callees: Vec<&'a str>,
        next: usize,
        cyc: bool,
        depth: usize,
    }
    let mut reaches_cycle: HashMap<String, bool> = HashMap::new();
    let mut depth: HashMap<String, usize> = HashMap::new();
    let mut on_stack: HashSet<&str> = HashSet::new();

    for root in &contract.methods {
        if reaches_cycle.contains_key(&root.name) {
            continue;
        }
        let mut stack: Vec<Frame> = Vec::new();
        let callees_of = |name: &str| -> Vec<&str> {
            call_graph
                .get(name)
                .map(|c| c.iter().map(|s| s.as_str()).collect())
                .unwrap_or_default()
        };
        on_stack.insert(root.name.as_str());
        stack.push(Frame { name: root.name.as_str(), callees: callees_of(&root.name), next: 0, cyc: false, depth: 0 });
        while let Some(top) = stack.last_mut() {
            if top.next < top.callees.len() {
                let callee = top.callees[top.next];
                top.next += 1;
                if !method_names.contains(callee) {
                    continue;
                }
                if on_stack.contains(callee) {
                    top.cyc = true;
                } else if let Some(&cyc) = reaches_cycle.get(callee) {
                    if cyc {
                        top.cyc = true;
                    } else {
                        top.depth = top.depth.max(1 + depth[callee]);
                    }
                } else {
                    on_stack.insert(callee);
                    let callees = callees_of(callee);
                    stack.push(Frame { name: callee, callees, next: 0, cyc: false, depth: 0 });
                }
                continue;
            }
            let done = stack.pop().expect("non-empty");
            on_stack.remove(done.name);
            reaches_cycle.insert(done.name.to_string(), done.cyc);
            depth.insert(done.name.to_string(), done.depth);
            if let Some(parent) = stack.last_mut() {
                if done.cyc {
                    parent.cyc = true;
                } else {
                    parent.depth = parent.depth.max(1 + done.depth);
                }
            }
        }
    }
    (reaches_cycle, depth)
}

fn collect_method_calls(stmts: &[Statement], calls: &mut HashSet<String>, bare: bool) {
    for stmt in stmts {
        collect_method_calls_in_statement(stmt, calls, bare);
    }
}

fn collect_method_calls_in_statement(stmt: &Statement, calls: &mut HashSet<String>, bare: bool) {
    match stmt {
        Statement::ExpressionStatement { expression, .. } => {
            collect_method_calls_in_expr(expression, calls, bare);
        }
        Statement::VariableDecl { init, .. } => {
            collect_method_calls_in_expr(init, calls, bare);
        }
        Statement::Assignment { target, value, .. } => {
            collect_method_calls_in_expr(target, calls, bare);
            collect_method_calls_in_expr(value, calls, bare);
        }
        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            collect_method_calls_in_expr(condition, calls, bare);
            collect_method_calls(then_branch, calls, bare);
            if let Some(else_stmts) = else_branch {
                collect_method_calls(else_stmts, calls, bare);
            }
        }
        Statement::ForStatement {
            init,
            condition,
            update,
            body,
            ..
        } => {
            collect_method_calls_in_statement(init, calls, bare);
            collect_method_calls_in_expr(condition, calls, bare);
            collect_method_calls_in_statement(update, calls, bare);
            collect_method_calls(body, calls, bare);
        }
        Statement::ReturnStatement { value, .. } => {
            if let Some(v) = value {
                collect_method_calls_in_expr(v, calls, bare);
            }
        }
    }
}

fn collect_method_calls_in_expr(expr: &Expression, calls: &mut HashSet<String>, bare: bool) {
    match expr {
        Expression::CallExpr { callee, args, .. } => {
            // Check if callee is `this.methodName` (PropertyAccess variant)
            if let Expression::PropertyAccess { property, .. } = callee.as_ref() {
                calls.insert(property.clone());
            }
            // Also check `this.method` via MemberExpr
            if let Expression::MemberExpr { object, property } = callee.as_ref() {
                if let Expression::Identifier { name, .. } = object.as_ref() {
                    if name == "this" {
                        calls.insert(property.clone());
                    }
                }
            }
            // N-180: the Solidity, Move and Java surfaces may call a helper as
            // a bare `m(...)`. Counted only for the recursion / call-depth
            // graph (`bare`), and only names of contract methods count there
            // (analyze_call_graph filters by method_names), so builtins are
            // unaffected.
            if let Expression::Identifier { name, .. } = callee.as_ref() {
                if bare {
                    calls.insert(name.clone());
                }
            }
            collect_method_calls_in_expr(callee, calls, bare);
            for arg in args {
                collect_method_calls_in_expr(arg, calls, bare);
            }
        }
        Expression::BinaryExpr { left, right, .. } => {
            collect_method_calls_in_expr(left, calls, bare);
            collect_method_calls_in_expr(right, calls, bare);
        }
        Expression::UnaryExpr { operand, .. } => {
            collect_method_calls_in_expr(operand, calls, bare);
        }
        Expression::MemberExpr { object, .. } => {
            collect_method_calls_in_expr(object, calls, bare);
        }
        Expression::TernaryExpr {
            condition,
            consequent,
            alternate,
        } => {
            collect_method_calls_in_expr(condition, calls, bare);
            collect_method_calls_in_expr(consequent, calls, bare);
            collect_method_calls_in_expr(alternate, calls, bare);
        }
        Expression::IndexAccess { object, index } => {
            collect_method_calls_in_expr(object, calls, bare);
            collect_method_calls_in_expr(index, calls, bare);
        }
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
            collect_method_calls_in_expr(operand, calls, bare);
        }
        Expression::ArrayLiteral { elements } => {
            for el in elements {
                collect_method_calls_in_expr(el, calls, bare);
            }
        }
        // Leaf nodes
        _ => {}
    }
}


// ---------------------------------------------------------------------------
// V24, V25: Warn about manual use of checkPreimage / getStateScript in
// StatefulSmartContract public methods.
// ---------------------------------------------------------------------------

fn warn_manual_preimage_usage(method: &MethodNode, warnings: &mut Vec<Diagnostic>) {
    let method_loc = method.source_location.clone();
    walk_expressions_in_body(&method.body, &mut |expr| {
        // V24: Detect manual checkPreimage(...)
        if let Expression::CallExpr { callee, .. } = expr {
            if let Expression::Identifier { name, .. } = callee.as_ref() {
                if name == "checkPreimage" {
                    warnings.push(Diagnostic::warning(format!(
                        "StatefulSmartContract auto-injects checkPreimage(); calling it manually in '{}' will cause a duplicate verification",
                        method.name
                    ), Some(method_loc.clone())));
                }
            }
            // V25: Detect manual this.getStateScript()
            if let Expression::PropertyAccess { property, .. } = callee.as_ref() {
                if property == "getStateScript" {
                    warnings.push(Diagnostic::warning(format!(
                        "StatefulSmartContract auto-injects state continuation; calling getStateScript() manually in '{}' is redundant",
                        method.name
                    ), Some(method_loc.clone())));
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// #131: locktime soundness — extractLocktime needs an extractSequence guard
// ---------------------------------------------------------------------------

/// Sentinel maximum nSequence: a tx is FINAL (ignores locktime) at this value.
const SEQUENCE_FINAL: u64 = 0xffff_ffff;

/// True when `expr` is a direct call to the named intrinsic, e.g. `f(...)`.
fn is_call_to_named(expr: &Expression, name: &str) -> bool {
    if let Expression::CallExpr { callee, .. } = expr {
        if let Expression::Identifier { name: callee_name, .. } = callee.as_ref() {
            return callee_name == name;
        }
    }
    false
}

/// True when `expr` reads the transaction locktime. Both the raw intrinsic
/// `extractLocktime(preimage)` and its ergonomic sugar `currentBlockHeight()`
/// (which the ANF pass desugars to `extractLocktime(txPreimage)`) count —
/// either read is unsound without a sequence-finality guard.
fn is_locktime_read(expr: &Expression) -> bool {
    is_call_to_named(expr, "extractLocktime") || is_call_to_named(expr, "currentBlockHeight")
}

/// True when `expr` is a comparison on `extractSequence(...)` that genuinely
/// EXCLUDES the finality sentinel `0xffffffff`, reading the field as the
/// unsigned 32-bit wire value it is (see `emit_unsigned_bin2num` in
/// `codegen/stack.rs`).
///
/// Accepted:
///   `extractSequence(pre) !== 0xffffffff`   and the reversed spelling
///   `extractSequence(pre) <  N`, 0 < N <= 0xffffffff   (reversed: `N > ...`)
///   `extractSequence(pre) <= N`, N <  0xffffffff   (reversed: `N >= ...`)
///
/// Deliberately NOT accepted: `<= 0xffffffff` and `>= 0xffffffff`. nSequence
/// cannot exceed 0xffffffff, so those are true for every transaction including
/// the final one — a tautology that used to silence this warning on a contract
/// with no guard at all (W1 / FinalCountdown).
///
/// Also NOT accepted: `extractSequence(pre) < 0`. Unsigned nSequence is never
/// negative, so that comparison is vacuous.
fn is_sequence_finality_guard(expr: &Expression) -> bool {
    let Expression::BinaryExpr { op, left, right, .. } = expr else {
        return false;
    };
    let final_sentinel = num_bigint::BigInt::from(SEQUENCE_FINAL);
    let is_final_sentinel = |e: &Expression| -> bool {
        matches!(e, Expression::BigIntLiteral { value } if *value == final_sentinel)
    };
    let zero = num_bigint::BigInt::from(0);
    let strict_bound_ok = |e: &Expression| -> bool {
        matches!(e, Expression::BigIntLiteral { value } if *value > zero && *value <= final_sentinel)
    };
    let non_strict_bound_ok = |e: &Expression| -> bool {
        matches!(e, Expression::BigIntLiteral { value } if *value < final_sentinel)
    };
    match op {
        BinaryOp::StrictNe => {
            (is_call_to_named(left, "extractSequence") && is_final_sentinel(right))
                || (is_call_to_named(right, "extractSequence") && is_final_sentinel(left))
        }
        BinaryOp::Lt => is_call_to_named(left, "extractSequence") && strict_bound_ok(right),
        BinaryOp::Le => is_call_to_named(left, "extractSequence") && non_strict_bound_ok(right),
        BinaryOp::Gt => is_call_to_named(right, "extractSequence") && strict_bound_ok(left),
        BinaryOp::Ge => is_call_to_named(right, "extractSequence") && non_strict_bound_ok(left),
        _ => false,
    }
}

/// True when asserting `expr` logically implies a sequence-finality guard.
/// A matching comparison nested under `!` (or `||`) does not count.
fn assertion_implies_sequence_guard(expr: &Expression) -> bool {
    if is_sequence_finality_guard(expr) {
        return true;
    }
    match expr {
        Expression::BinaryExpr { op: BinaryOp::And, left, right, .. } => {
            assertion_implies_sequence_guard(left) || assertion_implies_sequence_guard(right)
        }
        _ => false,
    }
}

/// #131: warn when `method` (transitively, through the private-helper call
/// graph) reads the tx locktime but never asserts the tx is non-final. A
/// locktime gate is not consensus-enforced unless `extractSequence !== 0xffffffff`
/// is also asserted — otherwise an all-final-sequence spend bypasses it.
/// Advisory (warning) only — no effect on emitted bytecode.
fn warn_locktime_without_sequence_guard(
    method: &MethodNode,
    contract: &ContractNode,
    warnings: &mut Vec<Diagnostic>,
) {
    // Map of private helper methods by name (BFS follows calls into these).
    let private_methods: HashMap<&str, &MethodNode> = contract
        .methods
        .iter()
        .filter(|m| m.visibility == Visibility::Private)
        .map(|m| (m.name.as_str(), m))
        .collect();

    let mut reads_locktime = false;
    let mut has_sequence_guard = false;
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(method.name.clone());
    let mut queue: std::collections::VecDeque<&MethodNode> = std::collections::VecDeque::new();
    queue.push_back(method);

    while let Some(current) = queue.pop_front() {
        walk_expressions_in_body(&current.body, &mut |expr| {
            if is_locktime_read(expr) {
                reads_locktime = true;
            }
            if is_assert_call(expr) {
                if let Expression::CallExpr { args, .. } = expr {
                    for arg in args {
                        if assertion_implies_sequence_guard(arg) {
                            has_sequence_guard = true;
                        }
                    }
                }
            }
        });
        // Follow calls into private helpers so a guard (or locktime read)
        // supplied by an inlined helper is seen by the public entry point.
        // Reuses the shared `collect_method_calls` recursion-detection helper.
        // Bare `h(...)` calls too (F-0175); only private-method names are
        // followed below.
        let mut calls = HashSet::new();
        collect_method_calls(&current.body, &mut calls, true);
        for callee in calls {
            if !visited.contains(&callee) {
                if let Some(m) = private_methods.get(callee.as_str()) {
                    visited.insert(callee.clone());
                    queue.push_back(m);
                }
            }
        }
    }

    if reads_locktime && !has_sequence_guard {
        warnings.push(Diagnostic::warning(
            format!(
                "method '{}' reads extractLocktime but does not assert \
                 extractSequence is not 0xffffffff; a locktime gate is not \
                 consensus-enforced unless the tx is non-final — add \
                 assert(extractSequence(this.txPreimage) !== 0xffffffffn)",
                method.name
            ),
            Some(method.source_location.clone()),
        ));
    }
}

// ---------------------------------------------------------------------------
// F-286: verifyRabinSig's public key must not be chosen by the spender
// ---------------------------------------------------------------------------

/// The one diagnostic every tier emits for F-286 (user decision R78).
pub const RABIN_PUBKEY_PROVENANCE_MESSAGE: &str =
    "verifyRabinSig public key (4th argument) must be a contract property or a literal; \
a spender-supplied Rabin modulus lets anyone forge a signature";

/// Per-method binding facts for the F-286 trust predicate.
struct RabinScope<'a> {
    method: &'a MethodNode,
    is_constructor: bool,
    params: HashSet<String>,
    /// Local name -> every value bound to it (inits + assignments).
    bindings: HashMap<String, Vec<&'a Expression>>,
    /// Names that are ever ++/--: never trusted.
    mutated: HashSet<String>,
    /// N-205: names declared as locals (a bare property write also lands in
    /// `bindings`).
    declared: HashSet<String>,
}

fn rabin_scope_collect<'a>(stmts: &'a [Statement], scope: &mut RabinScope<'a>) {
    fn note_mutations(expr: &Expression, mutated: &mut HashSet<String>) {
        walk_expression(expr, &mut |e| match e {
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                if let Expression::Identifier { name, .. } = operand.as_ref() {
                    mutated.insert(name.clone());
                }
            }
            _ => {}
        });
    }
    for stmt in stmts {
        match stmt {
            Statement::VariableDecl { name, init, .. } => {
                scope.declared.insert(name.clone());
                scope.bindings.entry(name.clone()).or_default().push(init);
                note_mutations(init, &mut scope.mutated);
            }
            Statement::Assignment { target, value, .. } => {
                if let Expression::Identifier { name, .. } = target {
                    scope.bindings.entry(name.clone()).or_default().push(value);
                }
                note_mutations(target, &mut scope.mutated);
                note_mutations(value, &mut scope.mutated);
            }
            Statement::ExpressionStatement { expression, .. } => note_mutations(expression, &mut scope.mutated),
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                note_mutations(condition, &mut scope.mutated);
                rabin_scope_collect(then_branch, scope);
                if let Some(e) = else_branch {
                    rabin_scope_collect(e, scope);
                }
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                rabin_scope_collect(std::slice::from_ref(init.as_ref()), scope);
                note_mutations(condition, &mut scope.mutated);
                rabin_scope_collect(std::slice::from_ref(update.as_ref()), scope);
                rabin_scope_collect(body, scope);
            }
            Statement::ReturnStatement { value, .. } => {
                if let Some(v) = value {
                    note_mutations(v, &mut scope.mutated);
                }
            }
        }
    }
}

/// Like `walk_expressions_in_body`, but also visits every `for` loop's init
/// and update, at any nesting depth.
fn walk_expressions_in_body_deep(stmts: &[Statement], visitor: &mut impl FnMut(&Expression)) {
    for stmt in stmts {
        match stmt {
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                walk_expression(condition, visitor);
                walk_expressions_in_body_deep(then_branch, visitor);
                if let Some(e) = else_branch {
                    walk_expressions_in_body_deep(e, visitor);
                }
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                walk_expressions_in_body_deep(std::slice::from_ref(init.as_ref()), visitor);
                walk_expression(condition, visitor);
                walk_expressions_in_body_deep(std::slice::from_ref(update.as_ref()), visitor);
                walk_expressions_in_body_deep(body, visitor);
            }
            _ => walk_expressions_in_statement(stmt, visitor),
        }
    }
}

fn rabin_private_callee<'a>(expr: &'a Expression, private: &HashMap<String, &MethodNode>) -> Option<(&'a str, &'a [Expression])> {
    if let Expression::CallExpr { callee, args, .. } = expr {
        let name = match callee.as_ref() {
            Expression::PropertyAccess { property, .. } => Some(property.as_str()),
            Expression::MemberExpr { object, property } => match object.as_ref() {
                Expression::Identifier { name, .. } if name == "this" => Some(property.as_str()),
                _ => None,
            },
            // F-0025: ANF lowering resolves a bare `f(...)` naming a private
            // method to that method, so a bare site is a call site too.
            Expression::Identifier { name, .. } => Some(name.as_str()),
            _ => None,
        };
        if let Some(n) = name {
            if private.contains_key(n) {
                return Some((n, args.as_slice()));
            }
        }
    }
    None
}

/// Every `this.<private>(...)` call in `stmts` (any depth, `for` init/update included).
fn rabin_collect_private_calls<'a>(
    stmts: &'a [Statement],
    private: &HashMap<String, &MethodNode>,
    out: &mut Vec<(&'a str, &'a [Expression])>,
) {
    fn expr<'a>(e: &'a Expression, private: &HashMap<String, &MethodNode>, out: &mut Vec<(&'a str, &'a [Expression])>) {
        if let Some(hit) = rabin_private_callee(e, private) {
            out.push(hit);
        }
        match e {
            Expression::CallExpr { callee, args, .. } => {
                expr(callee, private, out);
                for a in args {
                    expr(a, private, out);
                }
            }
            Expression::BinaryExpr { left, right, .. } => {
                expr(left, private, out);
                expr(right, private, out);
            }
            Expression::UnaryExpr { operand, .. }
            | Expression::IncrementExpr { operand, .. }
            | Expression::DecrementExpr { operand, .. } => expr(operand, private, out),
            Expression::TernaryExpr { condition, consequent, alternate } => {
                expr(condition, private, out);
                expr(consequent, private, out);
                expr(alternate, private, out);
            }
            Expression::MemberExpr { object, .. } => expr(object, private, out),
            Expression::IndexAccess { object, index } => {
                expr(object, private, out);
                expr(index, private, out);
            }
            Expression::ArrayLiteral { elements } => {
                for el in elements {
                    expr(el, private, out);
                }
            }
            _ => {}
        }
    }
    for stmt in stmts {
        match stmt {
            Statement::VariableDecl { init, .. } => expr(init, private, out),
            Statement::Assignment { target, value, .. } => {
                expr(target, private, out);
                expr(value, private, out);
            }
            Statement::ExpressionStatement { expression, .. } => expr(expression, private, out),
            Statement::IfStatement { condition, then_branch, else_branch, .. } => {
                expr(condition, private, out);
                rabin_collect_private_calls(then_branch, private, out);
                if let Some(e) = else_branch {
                    rabin_collect_private_calls(e, private, out);
                }
            }
            Statement::ForStatement { init, condition, update, body, .. } => {
                rabin_collect_private_calls(std::slice::from_ref(init.as_ref()), private, out);
                expr(condition, private, out);
                rabin_collect_private_calls(std::slice::from_ref(update.as_ref()), private, out);
                rabin_collect_private_calls(body, private, out);
            }
            Statement::ReturnStatement { value, .. } => {
                if let Some(v) = value {
                    expr(v, private, out);
                }
            }
        }
    }
}

fn rabin_is_trusted(
    expr: &Expression,
    scope: &RabinScope,
    property_names: &HashSet<&str>,
    trusted_params: &HashMap<String, HashSet<usize>>,
    visiting: &mut HashSet<String>,
) -> bool {
    match expr {
        Expression::PropertyAccess { .. } => true,
        Expression::MemberExpr { object, .. } => {
            matches!(object.as_ref(), Expression::Identifier { name, .. } if name == "this")
        }
        Expression::BigIntLiteral { .. } => true,
        Expression::Identifier { name, .. } => {
            let is_param = scope.params.contains(name);
            let locals = scope.bindings.get(name);
            if !is_param && locals.is_none() {
                return property_names.contains(name.as_str());
            }
            if scope.mutated.contains(name) {
                return false;
            }
            if is_param {
                let m = scope.method;
                if m.visibility != Visibility::Private || scope.is_constructor {
                    return false;
                }
                let idx = m.params.iter().position(|p| &p.name == name);
                let ok = match (idx, trusted_params.get(&m.name)) {
                    (Some(i), Some(set)) => set.contains(&i),
                    _ => false,
                };
                if !ok {
                    return false;
                }
            }
            if let Some(values) = locals {
                if visiting.contains(name) {
                    return false;
                }
                visiting.insert(name.clone());
                let ok = values
                    .iter()
                    .all(|v| rabin_is_trusted(v, scope, property_names, trusted_params, visiting));
                visiting.remove(name);
                if !ok {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// F-286: `verifyRabinSig(msg, sig, padding, n)` checks `(sig² + padding) mod
/// n == SHA256(msg) mod n`; a spender who picks `n` forges any message. The
/// 4th argument must be a property read (`this.x`, or a bare identifier naming
/// a property no param/local shadows), a bigint literal, a local whose init
/// and every assignment are trusted, or a private-method parameter that every
/// call site (at least one) binds to a trusted value (least fixed point).
/// Mirrors `checkRabinPubKeyProvenance` in the TS reference.
fn check_rabin_pubkey_provenance(contract: &ContractNode, errors: &mut Vec<Diagnostic>) {
    let property_names: HashSet<&str> = contract.properties.iter().map(|p| p.name.as_str()).collect();
    let mut private: HashMap<String, &MethodNode> = HashMap::new();
    for m in &contract.methods {
        if m.visibility == Visibility::Private {
            private.insert(m.name.clone(), m);
        }
    }

    let mut scopes: Vec<RabinScope> = Vec::new();
    let all = std::iter::once((&contract.constructor, true)).chain(contract.methods.iter().map(|m| (m, false)));
    for (m, is_ctor) in all {
        let mut scope = RabinScope {
            method: m,
            is_constructor: is_ctor,
            params: m.params.iter().map(|p| p.name.clone()).collect(),
            bindings: HashMap::new(),
            mutated: HashSet::new(),
            declared: HashSet::new(),
        };
        rabin_scope_collect(&m.body, &mut scope);
        scopes.push(scope);
    }

    // Every call site of every private method: (callee, args, caller scope index).
    let mut call_sites: HashMap<String, Vec<(&[Expression], usize)>> = HashMap::new();
    for name in private.keys() {
        call_sites.insert(name.clone(), Vec::new());
    }
    for (si, scope) in scopes.iter().enumerate() {
        let mut found: Vec<(&str, &[Expression])> = Vec::new();
        rabin_collect_private_calls(&scope.method.body, &private, &mut found);
        for (callee, args) in found {
            call_sites.get_mut(callee).unwrap().push((args, si));
        }
    }

    let mut trusted_params: HashMap<String, HashSet<usize>> =
        private.keys().map(|k| (k.clone(), HashSet::new())).collect();
    let mut changed = true;
    while changed {
        changed = false;
        for (name, m) in &private {
            let sites = &call_sites[name];
            if sites.is_empty() {
                continue;
            }
            for i in 0..m.params.len() {
                if trusted_params[name].contains(&i) {
                    continue;
                }
                let all_ok = sites.iter().all(|(args, si)| match args.get(i) {
                    Some(a) => rabin_is_trusted(a, &scopes[*si], &property_names, &trusted_params, &mut HashSet::new()),
                    None => false,
                });
                if all_ok {
                    trusted_params.get_mut(name).unwrap().insert(i);
                    changed = true;
                }
            }
        }
    }

    for scope in &scopes {
        // N-464 (user decision R186): each refusal is anchored at the 4th
        // argument itself; the method only when the argument has no location.
        let mut bad: Vec<SourceLocation> = Vec::new();
        walk_expressions_in_body_deep(&scope.method.body, &mut |e| {
            if let Expression::CallExpr { callee, args, .. } = e {
                if let Expression::Identifier { name, .. } = callee.as_ref() {
                    if name == "verifyRabinSig"
                        && args.len() >= 4
                        && !rabin_is_trusted(&args[3], scope, &property_names, &trusted_params, &mut HashSet::new())
                    {
                        bad.push(
                            crate::frontend::typecheck::expr_loc(&args[3])
                                .unwrap_or(&scope.method.source_location)
                                .clone(),
                        );
                    }
                }
            }
        });
        for loc in bad {
            errors.push(Diagnostic::error(RABIN_PUBKEY_PROVENANCE_MESSAGE, Some(loc)));
        }
    }

    // N-205 (a): a MUTABLE key property is state the previous spend chose, so
    // outside the constructor it may only be written with a trusted value.
    // KEY properties: those whose value reaches a 4th argument, closed under
    // "is written into a key property".
    let ctx = RabinCtx { scopes: &scopes, call_sites: &call_sites, property_names: &property_names };
    let mut key_props: HashSet<String> = HashSet::new();
    for (si, scope) in scopes.iter().enumerate() {
        walk_expressions_in_body_deep(&scope.method.body, &mut |e| {
            if let Expression::CallExpr { callee, args, .. } = e {
                if let Expression::Identifier { name, .. } = callee.as_ref() {
                    if name == "verifyRabinSig" && args.len() >= 4 {
                        rabin_sources_of(&args[3], si, &ctx, &mut key_props, &mut HashSet::new());
                    }
                }
            }
        });
    }

    // Every write to a property outside the constructor: (prop, value, scope
    // index). `None` is ++/--, which no value makes trusted.
    let mutable_props: Vec<&str> =
        contract.properties.iter().filter(|p| !p.readonly).map(|p| p.name.as_str()).collect();
    // F-0075: addOutput values are positional over the EXPANDED state slots
    // (pass 3b turns `arr: FixedArray<T, N>` into N leaves, recursively), so
    // each slot carries the name of the declared property it belongs to.
    fn push_slots<'a>(name: &'a str, t: &TypeNode, out: &mut Vec<&'a str>) {
        if let TypeNode::FixedArray { element, length } = t {
            if *length > 0 {
                for _ in 0..*length {
                    push_slots(name, element, out);
                }
                return;
            }
        }
        out.push(name);
    }
    let mut add_output_slots: Vec<&str> = Vec::new();
    for p in contract.properties.iter().filter(|p| !p.readonly) {
        push_slots(p.name.as_str(), &p.prop_type, &mut add_output_slots);
    }
    let mut writes: Vec<(String, Option<Expression>, usize)> = Vec::new();
    for (si, scope) in scopes.iter().enumerate() {
        if scope.is_constructor {
            continue;
        }
        rabin_collect_assignments(&scope.method.body, scope, &property_names, si, &mut writes);
        walk_expressions_in_body_deep(&scope.method.body, &mut |e| match e {
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                if let Some(prop) = rabin_written_prop(operand, scope, &property_names) {
                    writes.push((prop, None, si));
                }
            }
            Expression::CallExpr { callee, args, .. } => {
                let is_add_output = match callee.as_ref() {
                    Expression::PropertyAccess { property, .. } | Expression::MemberExpr { property, .. } => {
                        property == "addOutput"
                    }
                    _ => false,
                };
                if is_add_output {
                    // addOutput(satoshis, ...values): positional over the
                    // expanded mutable state slots in declaration order. A single
                    // array-literal value list (the Zig tuple form) is
                    // unpacked, as ANF lowering's flatten_add_output_args does.
                    let flat = crate::frontend::anf_lower::flatten_add_output_args(args);
                    for (i, value) in flat.iter().skip(1).enumerate() {
                        if let Some(prop) = add_output_slots.get(i) {
                            writes.push((prop.to_string(), Some(value.clone()), si));
                        }
                    }
                }
            }
            _ => {}
        });
    }

    let trusted = |v: &Expression, si: usize| {
        rabin_is_trusted(v, &scopes[si], &property_names, &trusted_params, &mut HashSet::new())
    };
    loop {
        let before = key_props.len();
        for (prop, value, si) in &writes {
            if let Some(v) = value {
                if key_props.contains(prop) && trusted(v, *si) {
                    rabin_sources_of(v, *si, &ctx, &mut key_props, &mut HashSet::new());
                }
            }
        }
        if key_props.len() == before {
            break;
        }
    }

    for (prop, value, si) in &writes {
        if !key_props.contains(prop) || !mutable_props.contains(&prop.as_str()) {
            continue;
        }
        if let Some(v) = value {
            if trusted(v, *si) {
                continue;
            }
        }
        errors.push(Diagnostic::error(
            rabin_key_write_message(prop),
            Some(scopes[*si].method.source_location.clone()),
        ));
    }
}

/// N-205 (a): the diagnostic every tier emits when a mutable key property is
/// written, outside the constructor, with a value the F-286 rule does not trust.
pub fn rabin_key_write_message(prop: &str) -> String {
    format!(
        "verifyRabinSig public key property '{}' may only be assigned a contract property or a literal \
outside the constructor; a spender-supplied Rabin modulus lets anyone forge a signature",
        prop
    )
}

struct RabinCtx<'s, 'a> {
    scopes: &'s [RabinScope<'a>],
    call_sites: &'s HashMap<String, Vec<(&'a [Expression], usize)>>,
    property_names: &'s HashSet<&'a str>,
}

/// N-205: the properties a trusted expression's value can come from, through
/// local aliases and private-helper call sites.
fn rabin_sources_of(
    expr: &Expression,
    si: usize,
    ctx: &RabinCtx,
    out: &mut HashSet<String>,
    visiting: &mut HashSet<(usize, String)>,
) {
    match expr {
        Expression::PropertyAccess { property, .. } => {
            out.insert(property.clone());
        }
        Expression::MemberExpr { object, property } => {
            if matches!(object.as_ref(), Expression::Identifier { name, .. } if name == "this") {
                out.insert(property.clone());
            }
        }
        Expression::Identifier { name, .. } => {
            let scope = &ctx.scopes[si];
            let is_param = scope.params.contains(name);
            let locals = scope.bindings.get(name);
            if !is_param && locals.is_none() {
                if ctx.property_names.contains(name.as_str()) {
                    out.insert(name.clone());
                }
                return;
            }
            if !visiting.insert((si, name.clone())) {
                return;
            }
            if let Some(values) = locals {
                for v in values {
                    rabin_sources_of(v, si, ctx, out, visiting);
                }
            }
            let m = scope.method;
            if is_param && m.visibility == Visibility::Private && !scope.is_constructor {
                if let Some(idx) = m.params.iter().position(|p| &p.name == name) {
                    if let Some(sites) = ctx.call_sites.get(&m.name) {
                        for (args, caller) in sites {
                            if let Some(a) = args.get(idx) {
                                rabin_sources_of(a, *caller, ctx, out, visiting);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// N-205: the property a write target names, if any.
fn rabin_written_prop(target: &Expression, scope: &RabinScope, property_names: &HashSet<&str>) -> Option<String> {
    match target {
        Expression::PropertyAccess { property, .. } => Some(property.clone()),
        Expression::MemberExpr { object, property } => match object.as_ref() {
            Expression::Identifier { name, .. } if name == "this" => Some(property.clone()),
            _ => None,
        },
        Expression::Identifier { name, .. }
            if property_names.contains(name.as_str())
                && !scope.params.contains(name)
                && !scope.declared.contains(name) =>
        {
            Some(name.clone())
        }
        _ => None,
    }
}

fn rabin_collect_assignments(
    stmts: &[Statement],
    scope: &RabinScope,
    property_names: &HashSet<&str>,
    si: usize,
    out: &mut Vec<(String, Option<Expression>, usize)>,
) {
    for stmt in stmts {
        match stmt {
            Statement::Assignment { target, value, .. } => {
                if let Some(prop) = rabin_written_prop(target, scope, property_names) {
                    out.push((prop, Some(value.clone()), si));
                }
            }
            Statement::IfStatement { then_branch, else_branch, .. } => {
                rabin_collect_assignments(then_branch, scope, property_names, si, out);
                if let Some(e) = else_branch {
                    rabin_collect_assignments(e, scope, property_names, si, out);
                }
            }
            Statement::ForStatement { init, update, body, .. } => {
                rabin_collect_assignments(std::slice::from_ref(init.as_ref()), scope, property_names, si, out);
                rabin_collect_assignments(std::slice::from_ref(update.as_ref()), scope, property_names, si, out);
                rabin_collect_assignments(body, scope, property_names, si, out);
            }
            _ => {}
        }
    }
}

fn walk_expressions_in_body(stmts: &[Statement], visitor: &mut impl FnMut(&Expression)) {
    for stmt in stmts {
        walk_expressions_in_statement(stmt, visitor);
    }
}

fn walk_expressions_in_statement(stmt: &Statement, visitor: &mut impl FnMut(&Expression)) {
    match stmt {
        Statement::ExpressionStatement { expression, .. } => {
            walk_expression(expression, visitor);
        }
        Statement::VariableDecl { init, .. } => {
            walk_expression(init, visitor);
        }
        Statement::Assignment { target, value, .. } => {
            walk_expression(target, visitor);
            walk_expression(value, visitor);
        }
        Statement::IfStatement {
            condition,
            then_branch,
            else_branch,
            ..
        } => {
            walk_expression(condition, visitor);
            walk_expressions_in_body(then_branch, visitor);
            if let Some(else_stmts) = else_branch {
                walk_expressions_in_body(else_stmts, visitor);
            }
        }
        Statement::ForStatement {
            init,
            condition,
            update,
            body,
            ..
        } => {
            walk_expressions_in_statement(init, visitor);
            walk_expression(condition, visitor);
            walk_expressions_in_statement(update, visitor);
            walk_expressions_in_body(body, visitor);
        }
        Statement::ReturnStatement { value, .. } => {
            if let Some(v) = value {
                walk_expression(v, visitor);
            }
        }
    }
}

fn walk_expression(expr: &Expression, visitor: &mut impl FnMut(&Expression)) {
    visitor(expr);
    match expr {
        Expression::CallExpr { callee, args, .. } => {
            walk_expression(callee, visitor);
            for arg in args {
                walk_expression(arg, visitor);
            }
        }
        Expression::BinaryExpr { left, right, .. } => {
            walk_expression(left, visitor);
            walk_expression(right, visitor);
        }
        Expression::UnaryExpr { operand, .. } => {
            walk_expression(operand, visitor);
        }
        Expression::TernaryExpr {
            condition,
            consequent,
            alternate,
        } => {
            walk_expression(condition, visitor);
            walk_expression(consequent, visitor);
            walk_expression(alternate, visitor);
        }
        Expression::MemberExpr { object, .. } => {
            walk_expression(object, visitor);
        }
        Expression::IndexAccess { object, index } => {
            walk_expression(object, visitor);
            walk_expression(index, visitor);
        }
        Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
            walk_expression(operand, visitor);
        }
        Expression::ArrayLiteral { elements } => {
            for el in elements {
                walk_expression(el, visitor);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontend::parser::parse_source;

    /// Helper: parse a TypeScript source string and return the ContractNode.
    fn parse_contract(source: &str) -> ContractNode {
        let result = parse_source(source, Some("test.runar.ts"));
        assert!(
            result.errors.is_empty(),
            "parse errors: {:?}",
            result.errors
        );
        result.contract.expect("expected a contract from parse")
    }

    #[test]
    fn test_valid_p2pkh_passes_validation() {
        let source = r#"
import { SmartContract, Addr, PubKey, Sig } from 'runar-lang';

class P2PKH extends SmartContract {
    readonly pubKeyHash: Addr;

    constructor(pubKeyHash: Addr) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    public unlock(sig: Sig, pubKey: PubKey) {
        assert(hash160(pubKey) === this.pubKeyHash);
        assert(checkSig(sig, pubKey));
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            result.errors.is_empty(),
            "expected no validation errors, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_missing_super_in_constructor_produces_error() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class Bad extends SmartContract {
    readonly x: bigint;

    constructor(x: bigint) {
        this.x = x;
    }

    public check(v: bigint) {
        assert(v === this.x);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.is_empty(),
            "expected validation errors for missing super()"
        );
        let has_super_error = result
            .errors
            .iter()
            .any(|e| e.message.to_lowercase().contains("super"));
        assert!(
            has_super_error,
            "expected error about super(), got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_public_method_not_ending_with_assert_produces_error() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class NoAssert extends SmartContract {
    readonly x: bigint;

    constructor(x: bigint) {
        super(x);
        this.x = x;
    }

    public check(v: bigint) {
        const sum = v + this.x;
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.is_empty(),
            "expected validation errors for missing assert at end of public method"
        );
        let has_assert_error = result
            .errors
            .iter()
            .any(|e| e.message.to_lowercase().contains("assert"));
        assert!(
            has_assert_error,
            "expected error about missing assert(), got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_direct_recursion_produces_error() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class Recursive extends SmartContract {
    readonly x: bigint;

    constructor(x: bigint) {
        super(x);
        this.x = x;
    }

    public check(v: bigint) {
        this.check(v);
        assert(v === this.x);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.is_empty(),
            "expected validation errors for recursion"
        );
        let has_recursion_error = result
            .errors
            .iter()
            .any(|e| e.message.to_lowercase().contains("recursion") || e.message.to_lowercase().contains("recursive"));
        assert!(
            has_recursion_error,
            "expected error about recursion, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_stateful_contract_passes_validation() {
        // StatefulSmartContract public methods don't need to end with assert
        // because the compiler auto-injects the final assert.
        let source = r#"
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
    count: bigint;

    constructor(count: bigint) {
        super(count);
        this.count = count;
    }

    public increment() {
        this.count++;
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            result.errors.is_empty(),
            "expected no validation errors for stateful contract, got: {:?}",
            result.errors
        );
    }

    /// Alias mirroring the name used in Go/Python test suites.
    #[test]
    fn test_constructor_missing_super_fails() {
        let source = r#"
import { SmartContract, Addr, PubKey, Sig } from 'runar-lang';

class P2PKH extends SmartContract {
    readonly pubKeyHash: Addr;

    constructor(pubKeyHash: Addr) {
        this.pubKeyHash = pubKeyHash;
    }

    public unlock(sig: Sig, pubKey: PubKey) {
        assert(hash160(pubKey) === this.pubKeyHash);
        assert(checkSig(sig, pubKey));
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.is_empty(),
            "expected validation errors for missing super()"
        );
        assert!(
            result.errors.iter().any(|e| e.message.to_lowercase().contains("super")),
            "expected error about super(), got: {:?}",
            result.errors
        );
    }

    /// Alias mirroring the name used in Go/Python test suites.
    #[test]
    fn test_public_method_missing_final_assert_fails() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class P2PKH extends SmartContract {
    readonly x: bigint;

    constructor(x: bigint) {
        super(x);
        this.x = x;
    }

    public unlock(val: bigint): void { const y = val + 1n; }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.is_empty(),
            "expected validation errors for missing assert at end of public method"
        );
        assert!(
            result.errors.iter().any(|e| e.message.to_lowercase().contains("assert")),
            "expected error about missing assert(), got: {:?}",
            result.errors
        );
    }

    /// Alias mirroring the name used in Go/Python test suites.
    #[test]
    fn test_direct_recursion_fails() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class Rec extends SmartContract {
    readonly x: bigint;

    constructor(x: bigint) {
        super(x);
        this.x = x;
    }

    public recurse(v: bigint) {
        this.recurse(v);
        assert(v === this.x);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.is_empty(),
            "expected validation errors for direct recursion"
        );
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.message.to_lowercase().contains("recursion") || e.message.to_lowercase().contains("recursive")),
            "expected error about recursion, got: {:?}",
            result.errors
        );
    }

    // -----------------------------------------------------------------------
    // #126: contract with no public methods
    // -----------------------------------------------------------------------

    #[test]
    fn test_no_public_methods_produces_error() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class NoPub extends SmartContract {
    readonly x: bigint;

    constructor(x: bigint) {
        super(x);
        this.x = x;
    }

    private helper(v: bigint): bigint {
        return v + this.x;
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.message.contains("no public methods")),
            "expected 'no public methods' error, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_public_method_passes_no_public_methods_check() {
        let source = r#"
import { SmartContract, Addr, PubKey, Sig } from 'runar-lang';

class P2PKH extends SmartContract {
    readonly pubKeyHash: Addr;

    constructor(pubKeyHash: Addr) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    public unlock(sig: Sig, pubKey: PubKey) {
        assert(hash160(pubKey) === this.pubKeyHash);
        assert(checkSig(sig, pubKey));
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.message.contains("no public methods")),
            "did not expect 'no public methods' error, got: {:?}",
            result.errors
        );
    }

    // -----------------------------------------------------------------------
    // #121: non-zero-start and countdown loops are now accepted (were rejected
    // under the earlier count-only ANF loop node).
    // -----------------------------------------------------------------------

    #[test]
    fn test_countdown_loop_gt_accepted() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class Countdown extends SmartContract {
    readonly n: bigint;

    constructor(n: bigint) {
        super(n);
        this.n = n;
    }

    public run(v: bigint) {
        let sum = 0n;
        for (let i = 3n; i > 0n; i--) {
            sum = sum + i;
        }
        assert(sum === v);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.message.contains("countdown loops are not supported")
                    || e.message.contains("must start at 0")),
            "countdown loop should be accepted (#121), got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_countdown_loop_ge_accepted() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class Countdown extends SmartContract {
    readonly n: bigint;

    constructor(n: bigint) {
        super(n);
        this.n = n;
    }

    public run(v: bigint) {
        let sum = 0n;
        for (let i = 3n; i >= 1n; i--) {
            sum = sum + i;
        }
        assert(sum === v);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.message.contains("countdown loops are not supported")
                    || e.message.contains("must start at 0")),
            "countdown loop should be accepted (#121), got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_non_zero_start_loop_accepted() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class NonZeroStart extends SmartContract {
    readonly n: bigint;

    constructor(n: bigint) {
        super(n);
        this.n = n;
    }

    public run(v: bigint) {
        let sum = 0n;
        for (let i = 1n; i < 3n; i++) {
            sum = sum + i;
        }
        assert(sum === v);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.message.contains("countdown loops are not supported")
                    || e.message.contains("must start at 0")),
            "non-zero-start loop should be accepted (#121), got: {:?}",
            result.errors
        );
    }

    #[test]
    fn test_zero_start_count_up_loop_passes() {
        let source = r#"
import { SmartContract } from 'runar-lang';

class ZeroStart extends SmartContract {
    readonly n: bigint;

    constructor(n: bigint) {
        super(n);
        this.n = n;
    }

    public run(v: bigint) {
        let sum = 0n;
        for (let i = 0n; i < 3n; i++) {
            sum += i;
        }
        assert(sum === v);
    }
}
"#;
        let contract = parse_contract(source);
        let result = validate(&contract);
        assert!(
            !result.errors.iter().any(|e| {
                e.message.contains("countdown loops are not supported")
                    || e.message.contains("must start at 0")
            }),
            "zero-start counting-up loop should not trigger loop-shape errors, got: {:?}",
            result.errors
        );
    }

    // -----------------------------------------------------------------------
    // F-063: array-literal elements are walked by every validator walker.
    //
    // Expression::ArrayLiteral was missing from collect_method_calls_in_expr,
    // walk_expression and sub_expressions, so a construct written inside
    // `[...]` (the only place checkMultiSig's arguments can be written)
    // escaped the rule those walkers enforce. Pre-fix the recursion shape
    // overflowed the stack in ANF inlining instead of being refused.
    //
    // Proves: validate() refuses each shape with the diagnostic it gives the
    // un-nested form. Does not prove: CLI exit status or cross-tier parity
    // (conformance/negatives N99+).
    // -----------------------------------------------------------------------

    fn f063_errors(source: &str) -> Vec<String> {
        validate(&parse_contract(source))
            .errors
            .into_iter()
            .map(|e| e.message)
            .collect()
    }

    fn f063_require(errors: &[String], needle: &str) {
        assert!(
            errors.iter().any(|m| m.contains(needle)),
            "expected an error containing {:?}, got: {:?}",
            needle,
            errors
        );
    }

    #[test]
    fn f063_recursion_inside_array_literal_detected() {
        let errs = f063_errors(
            r#"
class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  private h(s: Sig): PubKey { assert(checkMultiSig([s], [this.h(s)])); return this.pk; }
  public unlock(s: Sig) { assert(checkMultiSig([s], [this.h(s)])); }
}
"#,
        );
        f063_require(&errs, "Recursion detected: method 'h'");
    }

    #[test]
    fn f063_odd_length_hex_inside_array_literal_rejected() {
        let errs = f063_errors(
            r#"
class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, toByteString('abc')])); }
}
"#,
        );
        f063_require(&errs, "ByteString literal 'abc' has odd length (3)");
    }

    #[test]
    fn f063_readonly_increment_inside_array_literal_rejected() {
        let errs = f063_errors(
            r#"
class C extends SmartContract {
  readonly n: bigint;
  readonly pk: PubKey;
  constructor(n: bigint, pk: PubKey) { super(n, pk); this.n = n; this.pk = pk; }
  public unlock(s: Sig) { const a = [this.n++]; assert(checkSig(s, this.pk)); }
}
"#,
        );
        f063_require(&errs, "cannot assign to readonly property 'n'");
    }

    #[test]
    fn f063_output_intrinsic_inside_array_literal_in_loop_rejected() {
        let errs = f063_errors(
            r#"
class C extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public step() {
    for (let i = 0n; i < 2n; i++) {
      const a = [this.addOutput(1000n, this.count)];
    }
    assert(true);
  }
}
"#,
        );
        f063_require(&errs, "Output intrinsic 'addOutput'");
    }

    // -----------------------------------------------------------------------
    // F-265 -- ByteString property initializers skip hex validation
    //
    // `is_literal_expression` only checks the literal's SHAPE (is this a
    // ByteStringLiteral / toByteString(<literal>) node at all?). It never
    // validated the hex FORMAT -- that check lives in `validate_expression`'s
    // `ByteStringLiteral` arm, which a method body reaches via the statement
    // walk but a property INITIALIZER never did: it is read directly off
    // `prop.initializer` in `validate_properties` and was never passed to
    // `validate_expression`. `readonly k: ByteString = "zzz" as ByteString;`
    // used to sail through this pass and only surface two passes later as
    // an opaque stack-lowering error ("invalid hex string length: 3") with
    // no source location.
    //
    // Proves: `validate()` itself now reports the hex-format diagnostic for
    // a malformed ByteString property initializer, in both the bare-literal
    // and `toByteString(...)` forms. Does not prove: a source LOCATION is
    // attached -- `Expression::ByteStringLiteral` carries none, and
    // `validate_expression`'s existing method-body check already pushes
    // `None` for the same diagnostic (see f063 tests above), so this is not
    // a regression. Also does not prove anything about any other tier; see
    // the TS peer test in `02-validate.test.ts` and the cross-tier parity
    // fixture in `conformance/negatives`.
    // -----------------------------------------------------------------------

    #[test]
    fn f265_odd_length_hex_property_initializer_rejected() {
        let errs = f063_errors(
            r#"
class BadHexInit extends SmartContract {
  readonly k: ByteString = "zzz" as ByteString;
  constructor() { super(); }
  public unlock() { assert(this.k === this.k); }
}
"#,
        );
        f063_require(&errs, "ByteString literal 'zzz' has odd length (3)");
    }

    #[test]
    fn f265_non_hex_property_initializer_rejected() {
        let errs = f063_errors(
            r#"
class BadHexInit2 extends SmartContract {
  readonly k: ByteString = "zz" as ByteString;
  constructor() { super(); }
  public unlock() { assert(this.k === this.k); }
}
"#,
        );
        f063_require(&errs, "ByteString literal 'zz' contains non-hex characters");
    }

    #[test]
    fn f265_odd_length_hex_inside_to_byte_string_property_initializer_rejected() {
        let errs = f063_errors(
            r#"
class BadHexInit3 extends SmartContract {
  readonly k: ByteString = toByteString('zzz');
  constructor() { super(); }
  public unlock() { assert(this.k === this.k); }
}
"#,
        );
        f063_require(&errs, "ByteString literal 'zzz' has odd length (3)");
    }

    // N-012. Proves: the expression walker behind the asm() gate visits all
    // three header slots (init, condition, update) of a `for` statement, so an
    // asm(...) call planted in any of them in a non-Unsafe contract is refused.
    // The AST is hand-built (mutated after parsing) because the for-update and
    // literal-init rules make these shapes unreachable from source today.
    // Does not prove: that any source program can reach this; only that a
    // future loosening of those rules cannot reopen the asm gate.
    fn n012_asm_call() -> Expression {
        Expression::CallExpr {
            callee: Box::new(Expression::Identifier { name: "asm".to_string(), source_location: None }),
            args: vec![],
            asm_return_type: None,
        }
    }

    fn n012_refuses_asm_in(slot: &str) {
        let source = r#"
import { SmartContract } from 'runar-lang';

class C extends SmartContract {
    readonly t: bigint;

    constructor(t: bigint) {
        super(t);
        this.t = t;
    }

    public verify(a: bigint) {
        let s: bigint = 0n;
        for (let i: bigint = 0n; i < 3n; i++) { s = s + a; }
        assert(s === this.t);
    }
}
"#;
        let mut contract = parse_contract(source);
        let mut planted = false;
        for stmt in contract.methods[0].body.iter_mut() {
            if let Statement::ForStatement {
                init,
                condition,
                update,
                source_location,
                ..
            } = stmt
            {
                match slot {
                    "init" => {
                        if let Statement::VariableDecl { init: e, .. } = init.as_mut() {
                            *e = n012_asm_call();
                        }
                    }
                    "condition" => *condition = n012_asm_call(),
                    _ => {
                        **update = Statement::ExpressionStatement {
                            expression: n012_asm_call(),
                            source_location: source_location.clone(),
                        };
                    }
                }
                planted = true;
            }
        }
        assert!(planted, "no ForStatement in method body");
        let result = validate(&contract);
        assert!(
            result.errors.iter().any(|e| e
                .message
                .contains("'asm' is only available in contracts extending UnsafeSmartContract")),
            "asm() in for-loop {} was not refused; got {:?}",
            slot,
            result.errors
        );
    }

    #[test]
    fn n012_asm_in_for_init_refused() {
        n012_refuses_asm_in("init");
    }

    #[test]
    fn n012_asm_in_for_condition_refused() {
        n012_refuses_asm_in("condition");
    }

    #[test]
    fn n012_asm_in_for_update_refused() {
        n012_refuses_asm_in("update");
    }

    // N-401. Proves: the method-call collector (behind the recursion check) and
    // the output-intrinsic search (behind the no-addOutput-in-a-loop rule)
    // visit all three header slots (init, condition, update) of a `for`
    // statement. A call planted only in a header slot is collected, and an
    // addOutput planted only in a NESTED loop's header is found from the
    // enclosing loop. The AST is hand-built (mutated after parsing) because
    // the for-update and literal-init rules make these shapes unreachable from
    // source today.
    // Does not prove: that any source program can reach these shapes today.
    fn n401_this_call(name: &str) -> Expression {
        Expression::CallExpr {
            callee: Box::new(Expression::PropertyAccess { property: name.to_string(), source_location: None }),
            args: vec![],
            asm_return_type: None,
        }
    }

    fn n401_plant(stmt: &mut Statement, slot: &str, expr: Expression) {
        if let Statement::ForStatement { init, condition, update, source_location, .. } = stmt {
            match slot {
                "init" => {
                    if let Statement::VariableDecl { init: e, .. } = init.as_mut() {
                        *e = expr;
                    }
                }
                "condition" => *condition = expr,
                _ => {
                    **update = Statement::ExpressionStatement {
                        expression: expr,
                        source_location: source_location.clone(),
                    };
                }
            }
        } else {
            panic!("not a ForStatement");
        }
    }

    fn n401_collects_call_in(slot: &str) {
        let source = r#"
import { SmartContract } from 'runar-lang';

class C extends SmartContract {
    readonly t: bigint;

    constructor(t: bigint) {
        super(t);
        this.t = t;
    }

    public m(a: bigint) {
        let s: bigint = 0n;
        for (let i: bigint = 0n; i < 3n; i++) { s = s + a; }
        assert(s === this.t);
    }
}
"#;
        let mut contract = parse_contract(source);
        let mut planted = false;
        for stmt in contract.methods[0].body.iter_mut() {
            if matches!(stmt, Statement::ForStatement { .. }) {
                n401_plant(stmt, slot, n401_this_call("m"));
                planted = true;
            }
        }
        assert!(planted, "no ForStatement in method body");
        let mut calls = HashSet::new();
        collect_method_calls(&contract.methods[0].body, &mut calls, true);
        assert!(
            calls.contains("m"),
            "collect_method_calls did not visit the for-loop {}; got {:?}",
            slot,
            calls
        );
    }

    #[test]
    fn n401_collect_method_calls_visits_for_init() {
        n401_collects_call_in("init");
    }

    #[test]
    fn n401_collect_method_calls_visits_for_condition() {
        n401_collects_call_in("condition");
    }

    #[test]
    fn n401_collect_method_calls_visits_for_update() {
        n401_collects_call_in("update");
    }

    fn n401_finds_nested_add_output_in(slot: &str) {
        let source = r#"
import { StatefulSmartContract } from 'runar-lang';

class C extends StatefulSmartContract {
    count: bigint;

    constructor(count: bigint) {
        super(count);
        this.count = count;
    }

    public m(a: bigint) {
        let s: bigint = 0n;
        for (let i: bigint = 0n; i < 3n; i++) {
            for (let j: bigint = 0n; j < 3n; j++) { s = s + a; }
        }
        this.count = s;
    }
}
"#;
        let mut contract = parse_contract(source);
        let mut planted = false;
        for stmt in contract.methods[0].body.iter_mut() {
            if let Statement::ForStatement { body, .. } = stmt {
                for inner in body.iter_mut() {
                    if matches!(inner, Statement::ForStatement { .. }) {
                        n401_plant(inner, slot, n401_this_call("addOutput"));
                        planted = true;
                    }
                }
            }
        }
        assert!(planted, "no nested ForStatement in method body");
        let result = validate(&contract);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.message.contains("Output intrinsic 'addOutput'")),
            "addOutput in nested for-loop {} was not found; got {:?}",
            slot,
            result.errors
        );
    }

    #[test]
    fn n401_output_intrinsic_search_visits_nested_for_init() {
        n401_finds_nested_add_output_in("init");
    }

    #[test]
    fn n401_output_intrinsic_search_visits_nested_for_condition() {
        n401_finds_nested_add_output_in("condition");
    }

    #[test]
    fn n401_output_intrinsic_search_visits_nested_for_update() {
        n401_finds_nested_add_output_in("update");
    }
}
