//! Pass 3b: Expand fixed-size array properties into scalar sibling fields.
//!
//! Runs after typecheck and before ANF lowering. Mirrors the TypeScript
//! reference at `packages/runar-compiler/src/passes/03b-expand-fixed-arrays.ts`.
//!
//! Semantics:
//!   - Expand every `FixedArray<T, N>` property into N scalar siblings
//!     `<base>__<i>`, recursively for nested arrays.
//!   - Attach a `synthetic_array_chain` marker (outermost first) to each
//!     leaf PropertyNode so the assembler can re-group them.
//!   - Distribute array-literal initializers; length mismatch is a compile
//!     error.
//!   - Rewrite `index_access`:
//!       - Literal index -> direct property access; out-of-range is an
//!         error.
//!       - Runtime index read at statement level -> if/else chain that
//!         reassigns `target`, using `board__{N-1}` as the fallback.
//!       - Runtime index read in expression context -> nested ternary chain
//!         terminating in the last slot (no bounds check, matches v1
//!         TicTacToe semantics).
//!       - Runtime index write -> if/else chain with `assert(false)` final
//!         else.
//!       - Nested literal-index chain (`self.grid[0][1]`) -> resolve to a
//!         single synthetic leaf.
//!       - Runtime index on nested FixedArray -> compile error.
//!   - `self.board[idx]++` / `--` in statement position -> desugared to
//!     `self.board[idx] = self.board[idx] +/- 1` before the index rewrite,
//!     so the write goes through the dispatch chain above. Downstream,
//!     both `anf_lower` and `side_effect_summary` only recognise an
//!     increment as a state mutation when its operand is a bare property
//!     access, so without this the mutation is silently discarded AND the
//!     method is classified terminal (no continuation assertion at all).
//!     The same shape in expression position is a compile error.
//!   - Non-pure index/value expressions are hoisted to fresh
//!     `__idx_K` / `__val_K` bindings.

use num_bigint::BigInt;
use std::collections::HashMap;

use super::ast::*;
use super::diagnostic::Diagnostic;
use super::typecheck::{is_bigint_subtype, is_bytestring_subtype};
use super::validator::is_to_byte_string_literal;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

pub struct ExpandResult {
    pub contract: ContractNode,
    pub errors: Vec<Diagnostic>,
}

/// Expand fixed-array properties in `contract` into scalar siblings and
/// rewrite every `index_access` on such properties into direct-access or
/// dispatch form. Pure AST -> AST.
pub fn expand_fixed_arrays(contract: &ContractNode) -> ExpandResult {
    let mut ctx = ExpandContext::new(contract);

    if !ctx.collect_arrays() {
        return ExpandResult {
            contract: contract.clone(),
            errors: ctx.errors,
        };
    }
    if !ctx.errors.is_empty() {
        return ExpandResult {
            contract: contract.clone(),
            errors: ctx.errors,
        };
    }
    if ctx.array_map.is_empty() {
        return ExpandResult {
            contract: contract.clone(),
            errors: Vec::new(),
        };
    }

    let new_properties = ctx.rewrite_properties();
    if !ctx.errors.is_empty() {
        return ExpandResult {
            contract: contract.clone(),
            errors: ctx.errors,
        };
    }

    ctx.in_constructor = true;
    let new_constructor = ctx.rewrite_method(&contract.constructor);
    ctx.in_constructor = false;
    let new_methods: Vec<MethodNode> = contract
        .methods
        .iter()
        .map(|m| ctx.rewrite_method(m))
        .collect();

    if !ctx.errors.is_empty() {
        return ExpandResult {
            contract: contract.clone(),
            errors: ctx.errors,
        };
    }

    let rewritten = ContractNode {
        name: contract.name.clone(),
        parent_class: contract.parent_class.clone(),
        properties: new_properties,
        constructor: new_constructor,
        methods: new_methods,
        source_file: contract.source_file.clone(),
    };

    ExpandResult {
        contract: rewritten,
        errors: ctx.errors,
    }
}

/// Which literal family a FixedArray element type demands, or `None` when the
/// type is not one this pass can judge (it then declines to complain). N-133.
///
/// The two predicates are typecheck.rs's, not copies -- a second list is how
/// the ByteString family drifted once already (see the N-076 note there).
fn family_of_element_type(t: &TypeNode) -> Option<&'static str> {
    let name = match t {
        TypeNode::Primitive(p) => p.as_str(),
        _ => return None,
    };
    if name == "boolean" {
        Some("boolean")
    } else if is_bigint_subtype(name) {
        Some("bigint")
    } else if is_bytestring_subtype(name) {
        Some("ByteString")
    } else {
        None
    }
}

/// The literal family of an initializer element, or `None` when the expression
/// is not a literal this pass can judge. N-133.
///
/// N-234: `toByteString('<hex>')` IS the ByteStringLiteral production (see
/// validator.rs's `is_to_byte_string_literal` and spec/grammar.md section
/// 11). Checking only the bare `ByteStringLiteral` AST node let a
/// call-wrapped ByteString element (`FixedArray<bigint, 2> =
/// [toByteString('ab'), 0n]`) slip past this family check.
fn family_of_literal(expr: &Expression) -> Option<&'static str> {
    if is_to_byte_string_literal(expr) {
        return Some("ByteString");
    }
    match expr {
        Expression::BigIntLiteral { .. } => Some("bigint"),
        // F-0405: `-<bigint literal>` is a literal initializer too
        // (validator.rs's `is_literal_expression`); without this arm it had no
        // family and a negated element in a boolean or ByteString slot was
        // never judged.
        Expression::UnaryExpr { op: UnaryOp::Neg, operand, .. }
            if matches!(operand.as_ref(), Expression::BigIntLiteral { .. }) =>
        {
            Some("bigint")
        }
        Expression::BoolLiteral { .. } => Some("boolean"),
        Expression::ByteStringLiteral { .. } => Some("ByteString"),
        _ => None,
    }
}


// ---------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ArrayMeta {
    root_name: String,
    /// The outermost FixedArray element type (primitive or nested).
    element_type: TypeNode,
    /// Outer length.
    length: usize,
    /// One entry per outer slot: `<root>__<i>`.
    slot_names: Vec<String>,
    /// `true` if each outer slot is itself a FixedArray.
    slot_is_array: bool,
    /// Nested metadata, keyed by slot name. Present iff `slot_is_array`.
    nested: HashMap<String, ArrayMeta>,
}

// ---------------------------------------------------------------------------
// Context
// ---------------------------------------------------------------------------

struct ExpandContext<'a> {
    contract: &'a ContractNode,
    errors: Vec<Diagnostic>,
    /// Top-level array properties by original name.
    array_map: HashMap<String, ArrayMeta>,
    /// Every synthetic intermediate array (nested levels), keyed by
    /// synthetic name (e.g. `Grid__0`).
    synthetic_arrays: HashMap<String, ArrayMeta>,
    temp_counter: usize,
    /// True while the constructor body is being rewritten.
    in_constructor: bool,
    /// Location of the statement currently being rewritten (R-137).
    ///
    /// `rewrite_index_access` and the increment-as-value refusal take no
    /// `SourceLocation` — they are reached from expression rewriting, which
    /// carries none — so their diagnostics were built with `None` while every
    /// sibling check in this file passes `Some(loc)`. The enclosing STATEMENT
    /// always has one, and `rewrite_statement` sets it here before dispatching.
    current_stmt_loc: Option<SourceLocation>,
    /// N-048: evaluation-order state for the statement being rewritten. A
    /// computed index is hoisted to a `const __idx_K` in front of its whole
    /// statement, which is only sound when nothing the statement evaluates
    /// earlier can observe or be observed by the move. `order_effect`: a side
    /// effect (`++`/`--`, a non-builtin call) was already evaluated;
    /// `order_read`: a non-literal value was already read; `order_cond`:
    /// inside an operand that is only conditionally evaluated (right of
    /// `&&`/`||`, a ternary arm).
    order_effect: bool,
    order_read: bool,
    order_cond: usize,
}

impl<'a> ExpandContext<'a> {
    fn new(contract: &'a ContractNode) -> Self {
        Self {
            contract,
            errors: Vec::new(),
            array_map: HashMap::new(),
            synthetic_arrays: HashMap::new(),
            temp_counter: 0,
            in_constructor: false,
            current_stmt_loc: None,
            order_effect: false,
            order_read: false,
            order_cond: 0,
        }
    }

    fn reset_order(&mut self) {
        self.order_effect = false;
        self.order_read = false;
        self.order_cond = 0;
    }

    fn fresh_idx_name(&mut self) -> String {
        let n = self.temp_counter;
        self.temp_counter += 1;
        format!("__idx_{}", n)
    }

    fn fresh_val_name(&mut self) -> String {
        let n = self.temp_counter;
        self.temp_counter += 1;
        format!("__val_{}", n)
    }

    /// Scan top-level properties for `fixed_array_type` entries and
    /// populate the array and synthetic maps.
    fn collect_arrays(&mut self) -> bool {
        for prop in &self.contract.properties {
            if !matches!(prop.prop_type, TypeNode::FixedArray { .. }) {
                continue;
            }
            let meta =
                match self.build_array_meta(&prop.name, &prop.prop_type, &prop.source_location) {
                    Some(m) => m,
                    None => return false,
                };
            self.array_map.insert(prop.name.clone(), meta);
        }
        true
    }

    fn build_array_meta(
        &mut self,
        root_name: &str,
        ty: &TypeNode,
        loc: &SourceLocation,
    ) -> Option<ArrayMeta> {
        let (element, length) = match ty {
            TypeNode::FixedArray { element, length } => (element.as_ref(), *length),
            _ => return None,
        };

        if let TypeNode::Primitive(PrimitiveTypeName::Void) = element {
            self.errors.push(Diagnostic::error(
                format!(
                    "FixedArray element type cannot be 'void' (property '{}')",
                    root_name
                ),
                Some(loc.clone()),
            ));
            return None;
        }
        if length == 0 {
            self.errors.push(Diagnostic::error(
                format!(
                    "FixedArray length must be a positive integer (property '{}')",
                    root_name
                ),
                Some(loc.clone()),
            ));
            return None;
        }

        let slot_names: Vec<String> = (0..length).map(|i| format!("{}__{}", root_name, i)).collect();

        let elem_is_array = matches!(element, TypeNode::FixedArray { .. });
        let mut nested: HashMap<String, ArrayMeta> = HashMap::new();
        if elem_is_array {
            for slot in &slot_names {
                let sub = self.build_array_meta(slot, element, loc)?;
                self.synthetic_arrays.insert(slot.clone(), sub.clone());
                nested.insert(slot.clone(), sub);
            }
        }

        Some(ArrayMeta {
            root_name: root_name.to_string(),
            element_type: element.clone(),
            length,
            slot_names,
            slot_is_array: elem_is_array,
            nested,
        })
    }

    // -----------------------------------------------------------------------
    // Property rewriting
    // -----------------------------------------------------------------------

    fn rewrite_properties(&mut self) -> Vec<PropertyNode> {
        let mut out: Vec<PropertyNode> = Vec::new();
        // Collect roots we are expanding so we can look up metas before the
        // iteration mutates `self.errors`.
        let props = self.contract.properties.clone();
        for prop in &props {
            if !matches!(prop.prop_type, TypeNode::FixedArray { .. }) {
                out.push(prop.clone());
                continue;
            }
            // Distribute initializer.
            let meta = match self.array_map.get(&prop.name).cloned() {
                Some(m) => m,
                None => continue,
            };
            let init_elems = match self.extract_array_literal_elements(prop, &meta) {
                ElementsResult::Error => return out,
                ElementsResult::Some(elems) => Some(elems),
                ElementsResult::None => None,
            };
            // F-098 (R35): `@embedAlways` on a FixedArray propagates to every slot.
            let expanded = self.expand_array_meta(
                &meta,
                prop.readonly,
                &prop.source_location,
                init_elems,
                Vec::new(),
                prop.embed_always,
            );
            out.extend(expanded);
        }
        out
    }

    fn extract_array_literal_elements(
        &mut self,
        prop: &PropertyNode,
        meta: &ArrayMeta,
    ) -> ElementsResult {
        let init = match &prop.initializer {
            Some(e) => e,
            None => return ElementsResult::None,
        };
        match init {
            Expression::ArrayLiteral { elements } => {
                if elements.len() != meta.length {
                    self.errors.push(Diagnostic::error(
                        format!(
                            "Initializer length {} does not match FixedArray length {} for property '{}'",
                            elements.len(),
                            meta.length,
                            prop.name
                        ),
                        Some(prop.source_location.clone()),
                    ));
                    return ElementsResult::Error;
                }
                ElementsResult::Some(elements.clone())
            }
            _ => {
                self.errors.push(Diagnostic::error(
                    format!(
                        "Property '{}' of type FixedArray must use an array literal initializer",
                        prop.name
                    ),
                    Some(prop.source_location.clone()),
                ));
                ElementsResult::Error
            }
        }
    }

    fn expand_array_meta(
        &mut self,
        meta: &ArrayMeta,
        readonly: bool,
        loc: &SourceLocation,
        initializer: Option<Vec<Expression>>,
        parent_chain: Vec<SyntheticArrayLevel>,
        embed_always: bool,
    ) -> Vec<PropertyNode> {
        let mut out: Vec<PropertyNode> = Vec::new();
        for i in 0..meta.length {
            let slot = &meta.slot_names[i];
            let slot_init: Option<Expression> = initializer
                .as_ref()
                .and_then(|elems| elems.get(i).cloned());

            let mut chain_here = parent_chain.clone();
            chain_here.push(SyntheticArrayLevel {
                base: meta.root_name.clone(),
                index: i,
                length: meta.length,
            });

            if meta.slot_is_array {
                let nested_meta = meta
                    .nested
                    .get(slot)
                    .cloned()
                    .expect("nested array meta must exist");
                let nested_init: Option<Vec<Expression>> = match slot_init {
                    None => None,
                    Some(Expression::ArrayLiteral { elements }) => {
                        if elements.len() != nested_meta.length {
                            self.errors.push(Diagnostic::error(
                                format!(
                                    "Nested FixedArray initializer length {} does not match expected length {}",
                                    elements.len(),
                                    nested_meta.length
                                ),
                                Some(loc.clone()),
                            ));
                            continue;
                        }
                        Some(elements)
                    }
                    Some(_) => {
                        self.errors.push(Diagnostic::error(
                            "Nested FixedArray element must be an array literal",
                            Some(loc.clone()),
                        ));
                        continue;
                    }
                };
                let nested_expanded =
                    self.expand_array_meta(&nested_meta, readonly, loc, nested_init, chain_here, embed_always);
                out.extend(nested_expanded);
            } else {
                // N-133: the element-type check. typecheck's array-literal
                // branch never sees a property initializer -- it is consumed
                // here -- so before this every tier accepted
                // `FixedArray<bigint, 2> = [1n, true]` and emitted a DIFFERENT
                // program (the boolean became the number 1, a hex literal
                // became a byte string under OP_ADD).
                // F-0406: an array literal has no literal family, so the check
                // below never judged one in a scalar slot; the slot kept it as
                // an initializer ANF lowering cannot read, and silently became
                // a constructor parameter.
                if let Some(Expression::ArrayLiteral { .. }) = slot_init.as_ref() {
                    let declared = match &meta.element_type {
                        TypeNode::Primitive(p) => p.as_str(),
                        _ => "FixedArray",
                    };
                    self.errors.push(Diagnostic::error(
                        format!(
                            "Property '{}' initializer element {} is an array literal, but the FixedArray element type is '{}'",
                            meta.root_name, i, declared
                        ),
                        Some(loc.clone()),
                    ));
                    continue;
                }
                if let Some(init) = slot_init.as_ref() {
                    if let (Some(want), Some(got)) =
                        (family_of_element_type(&meta.element_type), family_of_literal(init))
                    {
                        if want != got {
                            let declared = match &meta.element_type {
                                TypeNode::Primitive(p) => p.as_str(),
                                _ => "FixedArray",
                            };
                            self.errors.push(Diagnostic::error(
                                format!(
                                    "Property '{}' initializer element {} is a {} literal, but the FixedArray element type is '{}'",
                                    meta.root_name, i, got, declared
                                ),
                                Some(loc.clone()),
                            ));
                        }
                    }
                }

                out.push(PropertyNode {
                    name: slot.clone(),
                    prop_type: meta.element_type.clone(),
                    readonly,
                    initializer: slot_init,
                    // Every slot inherits the root property's @embedAlways (R35).
                    embed_always,
                    source_location: loc.clone(),
                    synthetic_array_chain: Some(chain_here),
                });
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // Method rewriting
    // -----------------------------------------------------------------------

    fn rewrite_method(&mut self, method: &MethodNode) -> MethodNode {
        let new_body = self.rewrite_statements(&method.body);
        MethodNode {
            return_type: None,
            name: method.name.clone(),
            params: method.params.clone(),
            body: new_body,
            visibility: method.visibility.clone(),
            // Issue #123: the @sighash directive is attached to the source
            // method; preserve it through fixed-array expansion.
            sighash_type: method.sighash_type,
            binding_variant: method.binding_variant.clone(),
            source_location: method.source_location.clone(),
        }
    }

    fn rewrite_statements(&mut self, stmts: &[Statement]) -> Vec<Statement> {
        let mut out: Vec<Statement> = Vec::new();
        for s in stmts {
            let produced = self.rewrite_statement(s);
            out.extend(produced);
        }
        out
    }

    fn rewrite_statement(&mut self, stmt: &Statement) -> Vec<Statement> {
        // R-137: remember where we are, so a refusal raised from inside
        // expression rewriting still reports a file:line:column.
        if let Some(loc) = statement_location(stmt) {
            self.current_stmt_loc = Some(loc);
        }
        self.reset_order();
        match stmt {
            Statement::VariableDecl { .. } => self.rewrite_variable_decl(stmt),
            Statement::Assignment { .. } => self.rewrite_assignment(stmt),
            Statement::IfStatement { .. } => self.rewrite_if_statement(stmt),
            Statement::ForStatement { .. } => self.rewrite_for_statement(stmt),
            Statement::ReturnStatement { .. } => self.rewrite_return_statement(stmt),
            Statement::ExpressionStatement { .. } => self.rewrite_expression_statement(stmt),
        }
    }

    fn rewrite_variable_decl(&mut self, stmt: &Statement) -> Vec<Statement> {
        let (name, var_type, _mutable, init, loc) = match stmt {
            Statement::VariableDecl {
                name,
                var_type,
                mutable,
                init,
                source_location,
            } => (
                name.clone(),
                var_type.clone(),
                *mutable,
                init.clone(),
                source_location.clone(),
            ),
            _ => unreachable!(),
        };

        // Statement-form dispatch for `const v = self.board[idx]`.
        let target_expr = Expression::Identifier { name: name.clone(), source_location: None };
        if let Some(stmt_form) = self.try_rewrite_read_as_statements(&init, &target_expr, &loc) {
            let mut out: Vec<Statement> = Vec::new();
            out.extend(stmt_form.prelude);
            out.push(Statement::VariableDecl {
                name,
                var_type,
                mutable: true,
                init: stmt_form.fallback_init,
                source_location: loc,
            });
            out.extend(stmt_form.dispatch);
            return out;
        }

        let mut prelude: Vec<Statement> = Vec::new();
        let new_init = self.rewrite_expression(&init, &mut prelude);
        let mut out: Vec<Statement> = Vec::new();
        out.extend(prelude);
        out.push(Statement::VariableDecl {
            name,
            var_type,
            mutable: _mutable,
            init: new_init,
            source_location: loc,
        });
        out
    }

    fn rewrite_assignment(&mut self, stmt: &Statement) -> Vec<Statement> {
        let (target, value, loc) = match stmt {
            Statement::Assignment {
                target,
                value,
                source_location,
            } => (target.clone(), value.clone(), source_location.clone()),
            _ => unreachable!(),
        };

        let mut prelude: Vec<Statement> = Vec::new();

        // Writes to `self.Board[...]`
        if let Expression::IndexAccess { object, index } = &target {
            // Try to resolve a nested literal-index chain.
            let chain = Expression::IndexAccess {
                object: object.clone(),
                index: index.clone(),
            };
            match self.try_resolve_literal_index_chain(&chain) {
                ChainResolve::Error => return prelude,
                ChainResolve::Leaf(name) => {
                    let rewritten_value = self.rewrite_expression(&value, &mut prelude);
                    let mut out = prelude;
                    out.push(Statement::Assignment {
                        target: Expression::PropertyAccess { property: name, source_location: None },
                        value: rewritten_value,
                        source_location: loc,
                    });
                    return out;
                }
                ChainResolve::None => {}
            }

            if let Expression::PropertyAccess { property, .. } = object.as_ref() {
                if self.array_map.contains_key(property) {
                    return self.rewrite_array_write(
                        property.clone(),
                        index.as_ref().clone(),
                        value,
                        loc,
                    );
                }
            }
            // Not a fixed-array index write — rewrite sub-expressions.
            let new_index = self.rewrite_expression(index, &mut prelude);
            let new_obj = self.rewrite_expression(object, &mut prelude);
            let new_value = self.rewrite_expression(&value, &mut prelude);
            // `self.grid[1][i] = v`: the literal outer hop has become the
            // synthetic sub-array `grid__1`, and indexing it at runtime has no
            // slot to address. Refuse here rather than in stack lowering (N-036).
            if as_literal_index(&new_index).is_none()
                && self.try_resolve_array_base(&new_obj).is_some()
            {
                self.errors.push(Diagnostic::error(
                    "Runtime index assignment on a nested FixedArray is not supported",
                    Some(loc.clone()),
                ));
                return prelude;
            }
            let mut out = prelude;
            out.push(Statement::Assignment {
                target: Expression::IndexAccess {
                    object: Box::new(new_obj),
                    index: Box::new(new_index),
                },
                value: new_value,
                source_location: loc,
            });
            return out;
        }

        // A write to the array itself (`this.a = <array>`) names a property that no
        // longer exists after this pass. Out of a conditional it reached codegen and
        // was dropped, together with the continuation when it was the method's only
        // state write. The constructor body is not compiled, so it is left alone.
        if let Expression::PropertyAccess { property, .. } = &target {
            if !self.in_constructor && self.array_map.contains_key(property) {
                self.errors.push(Diagnostic::error(
                    format!(
                        "cannot reassign entire FixedArray property '{}' (only element writes are supported)",
                        property
                    ),
                    Some(loc.clone()),
                ));
                return vec![stmt.clone()];
            }
        }

        // Statement-form dispatch for `target = self.board[idx]`.
        if matches!(
            target,
            Expression::Identifier { .. } | Expression::PropertyAccess { .. }
        ) {
            if let Some(stmt_form) = self.try_rewrite_read_as_statements(&value, &target, &loc) {
                let mut out: Vec<Statement> = Vec::new();
                out.extend(stmt_form.prelude);
                out.push(Statement::Assignment {
                    target: target.clone(),
                    value: stmt_form.fallback_init,
                    source_location: loc.clone(),
                });
                out.extend(stmt_form.dispatch);
                return out;
            }
        }

        let new_target = self.rewrite_expression(&target, &mut prelude);
        let new_value = self.rewrite_expression(&value, &mut prelude);
        let mut out = prelude;
        out.push(Statement::Assignment {
            target: new_target,
            value: new_value,
            source_location: loc,
        });
        out
    }

    fn rewrite_if_statement(&mut self, stmt: &Statement) -> Vec<Statement> {
        let (condition, then_branch, else_branch, loc) = match stmt {
            Statement::IfStatement {
                condition,
                then_branch,
                else_branch,
                source_location,
            } => (
                condition.clone(),
                then_branch.clone(),
                else_branch.clone(),
                source_location.clone(),
            ),
            _ => unreachable!(),
        };
        let mut prelude: Vec<Statement> = Vec::new();
        let new_cond = self.rewrite_expression(&condition, &mut prelude);
        let new_then = self.rewrite_statements(&then_branch);
        let new_else = else_branch.as_ref().map(|e| self.rewrite_statements(e));
        let mut out = prelude;
        out.push(Statement::IfStatement {
            condition: new_cond,
            then_branch: new_then,
            else_branch: new_else,
            source_location: loc,
        });
        out
    }

    fn rewrite_for_statement(&mut self, stmt: &Statement) -> Vec<Statement> {
        let (init, condition, update, body, loc) = match stmt {
            Statement::ForStatement {
                init,
                condition,
                update,
                body,
                source_location,
            } => (
                init.clone(),
                condition.clone(),
                update.clone(),
                body.clone(),
                source_location.clone(),
            ),
            _ => unreachable!(),
        };

        let mut prelude: Vec<Statement> = Vec::new();
        let new_cond = self.rewrite_expression(&condition, &mut prelude);

        self.reset_order();
        let mut init_prelude: Vec<Statement> = Vec::new();
        let new_init_stmt = match init.as_ref() {
            Statement::VariableDecl {
                name,
                var_type,
                mutable,
                init: init_expr,
                source_location,
            } => {
                let new_init_expr = self.rewrite_expression(init_expr, &mut init_prelude);
                Statement::VariableDecl {
                    name: name.clone(),
                    var_type: var_type.clone(),
                    mutable: *mutable,
                    init: new_init_expr,
                    source_location: source_location.clone(),
                }
            }
            other => other.clone(),
        };
        if !init_prelude.is_empty() {
            prelude.extend(init_prelude);
        }

        let new_update_list = self.rewrite_statement(update.as_ref());
        let mut new_body = self.rewrite_statements(&body);
        let new_update: Statement = if new_update_list.len() == 1 {
            new_update_list.into_iter().next().unwrap()
        } else {
            let mut list = new_update_list;
            let tail = list.pop().expect("non-empty list");
            new_body.extend(list);
            tail
        };

        let mut out = prelude;
        out.push(Statement::ForStatement {
            init: Box::new(new_init_stmt),
            condition: new_cond,
            update: Box::new(new_update),
            body: new_body,
            source_location: loc,
        });
        out
    }

    fn rewrite_return_statement(&mut self, stmt: &Statement) -> Vec<Statement> {
        let (value, loc) = match stmt {
            Statement::ReturnStatement {
                value,
                source_location,
            } => (value.clone(), source_location.clone()),
            _ => unreachable!(),
        };
        match value {
            None => vec![Statement::ReturnStatement {
                value: None,
                source_location: loc,
            }],
            Some(v) => {
                let mut prelude: Vec<Statement> = Vec::new();
                let new_v = self.rewrite_expression(&v, &mut prelude);
                let mut out = prelude;
                out.push(Statement::ReturnStatement {
                    value: Some(new_v),
                    source_location: loc,
                });
                out
            }
        }
    }

    fn rewrite_expression_statement(&mut self, stmt: &Statement) -> Vec<Statement> {
        let (expression, loc) = match stmt {
            Statement::ExpressionStatement {
                expression,
                source_location,
            } => (expression.clone(), source_location.clone()),
            _ => unreachable!(),
        };
        let mut prelude: Vec<Statement> = Vec::new();

        // `self.board[idx]++` / `--` in statement position. The generic
        // expression rewrite below turns `self.board[idx]` into a read
        // dispatch ternary, and both ANF lowering and the side-effect
        // summary only recognise an increment as a state mutation when its
        // operand is a bare `PropertyAccess`. Left alone, the new value is
        // computed and DISCARDED: no `update_prop`, `mutates_state` stays
        // false, and `ContinuationShape` calls the method terminal, so NO
        // continuation assertion is injected for a method that does mutate
        // state. Desugar to the assignment form, which already routes
        // through `rewrite_array_write`. Statement position discards the
        // expression's value, so prefix and postfix are equivalent here.
        if let Expression::IncrementExpr { operand, .. }
        | Expression::DecrementExpr { operand, .. } = &expression
        {
            if matches!(operand.as_ref(), Expression::IndexAccess { .. }) {
                let op = if matches!(expression, Expression::IncrementExpr { .. }) {
                    BinaryOp::Add
                } else {
                    BinaryOp::Sub
                };
                // Bind every impure index to a `const` first: the desugar
                // names the element twice (read + write) and each index must
                // be evaluated exactly once.
                let target = self.stabilize_index_chain(operand, &mut prelude);
                let assignment = Statement::Assignment {
                    target: target.clone(),
                    value: Expression::BinaryExpr {
                        // D12 FE-F1: typecheck already required a bigint operand for ++/--.
                        operand_type: operand_slot(OperandType::Numeric),
                        op,
                        left: Box::new(target),
                        right: Box::new(Expression::BigIntLiteral {
                            value: BigInt::from(1),
                        }),
                        source_location: None,
                    },
                    source_location: loc,
                };
                let mut out = prelude;
                out.extend(self.rewrite_assignment(&assignment));
                return out;
            }
        }

        let new_expr = self.rewrite_expression(&expression, &mut prelude);
        let mut out = prelude;
        out.push(Statement::ExpressionStatement {
            expression: new_expr,
            source_location: loc,
        });
        out
    }

    /// `self.board[idx]++` used for its VALUE (not in statement position)
    /// cannot be desugared to an assignment, and the increment lowering has
    /// no way to write back through a dispatch chain. Silently dropping the
    /// write is the dangerous outcome — reject it instead.
    fn reject_array_element_mutation_in_expression(&mut self, operand: &Expression, op: &str) {
        if !matches!(operand, Expression::IndexAccess { .. }) {
            return;
        }
        let mut base = operand;
        while let Expression::IndexAccess { object, .. } = base {
            base = object;
        }
        if self.try_resolve_array_base(base).is_some() {
            self.errors.push(Diagnostic::error(
                format!(
                    "`{}` on a FixedArray element is only supported as a statement; \
                     assign the result explicitly instead",
                    op
                ),
                self.current_stmt_loc.clone(),
            ));
        }
    }

    /// Rewrite every index in an index-access chain so the chain can be
    /// safely duplicated: impure indices are hoisted to a fresh `__idx_K`
    /// binding, pure ones are left in place. The base object is returned
    /// untouched — `rewrite_assignment` resolves it.
    fn stabilize_index_chain(
        &mut self,
        expr: &Expression,
        prelude: &mut Vec<Statement>,
    ) -> Expression {
        match expr {
            Expression::IndexAccess { object, index } => {
                let new_object = self.stabilize_index_chain(object, prelude);
                let new_index = if is_pure_reference(index) {
                    index.as_ref().clone()
                } else {
                    let rewritten = self.rewrite_expression(index, prelude);
                    self.hoist_if_impure(rewritten, prelude, HoistTag::Idx)
                };
                Expression::IndexAccess {
                    object: Box::new(new_object),
                    index: Box::new(new_index),
                }
            }
            other => other.clone(),
        }
    }

    // -----------------------------------------------------------------------
    // Expression rewriting
    // -----------------------------------------------------------------------

    fn rewrite_expression(&mut self, expr: &Expression, prelude: &mut Vec<Statement>) -> Expression {
        match expr {
            Expression::IndexAccess { object, index } => {
                self.rewrite_index_access(object, index, prelude)
            }
            Expression::BinaryExpr { op, left, right, operand_type, .. } => {
                let l = self.rewrite_expression(left, prelude);
                // spec §3.7: the right operand of && / || is conditional.
                let short_circuit = matches!(op, BinaryOp::And | BinaryOp::Or);
                if short_circuit {
                    self.order_cond += 1;
                }
                let r = self.rewrite_expression(right, prelude);
                if short_circuit {
                    self.order_cond -= 1;
                }
                Expression::BinaryExpr {
                    // D12 FE-F1: the rebuilt node keeps the checker's tag.
                    operand_type: operand_type.clone(),
                    op: op.clone(),
                    left: Box::new(l),
                    right: Box::new(r),
                    source_location: None,
                }
            }
            Expression::UnaryExpr { op, operand, operand_type, .. } => {
                let o = self.rewrite_expression(operand, prelude);
                Expression::UnaryExpr {
                    // D12 FE-F1: the rebuilt node keeps the checker's tag.
                    operand_type: operand_type.clone(),
                    op: op.clone(),
                    operand: Box::new(o),
                    source_location: None,
                }
            }
            Expression::CallExpr {
                callee,
                args,
                asm_return_type,
            } => {
                // The callee names a function; it is not a value read.
                let read_before_callee = self.order_read;
                let c = self.rewrite_expression(callee, prelude);
                self.order_read = read_before_callee;
                let new_args: Vec<Expression> = args
                    .iter()
                    .map(|a| self.rewrite_expression(a, prelude))
                    .collect();
                if is_effectful_callee(callee, self.contract) {
                    self.order_effect = true;
                }
                Expression::CallExpr {
                    callee: Box::new(c),
                    args: new_args,
                    // R-026: the captured return type of an expression-form
                    // `asm<T>()` decides whether `+` lowers to OP_CAT or
                    // OP_ADD. Dropping it here turned a byte concat into a
                    // numeric add for any contract that also declares a
                    // FixedArray property.
                    asm_return_type: asm_return_type.clone(),
                }
            }
            Expression::MemberExpr { object, property } => {
                let o = self.rewrite_expression(object, prelude);
                Expression::MemberExpr {
                    object: Box::new(o),
                    property: property.clone(),
                }
            }
            Expression::TernaryExpr {
                condition,
                consequent,
                alternate,
            } => {
                let c = self.rewrite_expression(condition, prelude);
                self.order_cond += 1;
                let t = self.rewrite_expression(consequent, prelude);
                let e = self.rewrite_expression(alternate, prelude);
                self.order_cond -= 1;
                Expression::TernaryExpr {
                    condition: Box::new(c),
                    consequent: Box::new(t),
                    alternate: Box::new(e),
                }
            }
            Expression::IncrementExpr { operand, prefix } => {
                self.reject_array_element_mutation_in_expression(operand, "++");
                let o = self.rewrite_expression(operand, prelude);
                self.order_effect = true;
                Expression::IncrementExpr {
                    operand: Box::new(o),
                    prefix: *prefix,
                }
            }
            Expression::DecrementExpr { operand, prefix } => {
                self.reject_array_element_mutation_in_expression(operand, "--");
                let o = self.rewrite_expression(operand, prelude);
                self.order_effect = true;
                Expression::DecrementExpr {
                    operand: Box::new(o),
                    prefix: *prefix,
                }
            }
            Expression::ArrayLiteral { elements } => {
                let new_elements: Vec<Expression> = elements
                    .iter()
                    .map(|e| self.rewrite_expression(e, prelude))
                    .collect();
                Expression::ArrayLiteral {
                    elements: new_elements,
                }
            }
            Expression::Identifier { .. } | Expression::PropertyAccess { .. } => {
                self.order_read = true;
                expr.clone()
            }
            Expression::BigIntLiteral { .. }
            | Expression::BoolLiteral { .. }
            | Expression::ByteStringLiteral { .. } => expr.clone(),
        }
    }

    /// Rewrite a runtime FixedArray index and hoist it if impure, refusing
    /// the hoist when it would change evaluation order (N-048). The binding
    /// lands in front of the whole statement, so it is refused when the read
    /// sits in a conditionally-evaluated operand, when an earlier part of the
    /// statement already had a side effect, or when the index's own side
    /// effect would move ahead of an earlier read. The AST has no
    /// let-expression, so binding the index at the read's own position is not
    /// expressible here.
    fn rewrite_and_hoist_index(
        &mut self,
        index: &Expression,
        prelude: &mut Vec<Statement>,
    ) -> Expression {
        let effect_before = self.order_effect;
        let read_before = self.order_read;
        let rewritten = self.rewrite_expression(index, prelude);
        if !is_pure_reference(&rewritten) {
            let effect_in_index = self.order_effect && !effect_before;
            if self.order_cond > 0 || effect_before || (effect_in_index && read_before) {
                self.errors.push(Diagnostic::error(
                    HOIST_ORDER_DIAGNOSTIC,
                    self.current_stmt_loc.clone(),
                ));
            }
        }
        self.hoist_if_impure(rewritten, prelude, HoistTag::Idx)
    }

    fn rewrite_index_access(
        &mut self,
        object: &Expression,
        index: &Expression,
        prelude: &mut Vec<Statement>,
    ) -> Expression {
        // Nested literal chain?
        let whole = Expression::IndexAccess {
            object: Box::new(object.clone()),
            index: Box::new(index.clone()),
        };
        match self.try_resolve_literal_index_chain(&whole) {
            ChainResolve::Error => return Expression::BigIntLiteral { value: BigInt::from(0) },
            ChainResolve::Leaf(name) => {
                self.order_read = true;
                return Expression::PropertyAccess { property: name, source_location: None };
            }
            ChainResolve::None => {}
        }

        let base_name = self.try_resolve_array_base(object);
        if base_name.is_none() {
            let new_obj = self.rewrite_expression(object, prelude);
            let new_idx = self.rewrite_expression(index, prelude);

            // R-167: a runtime index on the SECOND level of a nested array.
            //
            // `try_resolve_array_base` only recognises a `PropertyAccess`
            // object, and for `self.g[0][i]` the object is itself an
            // `IndexAccess`, so control reached this generic path. The
            // rewritten form `g__0[i]` then survived into ANF and died in STACK
            // LOWERING, telling the author that `g__0` — a synthetic this pass
            // invents, appearing nowhere in their source — has no deploy-time
            // slot. Two passes downstream of the one that knows what is wrong.
            //
            // After the rewrite the object IS a `PropertyAccess` naming that
            // synthetic, so re-asking the same question catches it. The message
            // is the one the first-level spelling has always given: they are
            // the same unsupported feature.
            if as_literal_index(&new_idx).is_none() && self.try_resolve_array_base(&new_obj).is_some()
            {
                self.errors.push(Diagnostic::error(
                    "Runtime index access on a nested FixedArray is not supported",
                    self.current_stmt_loc.clone(),
                ));
                return Expression::BigIntLiteral { value: BigInt::from(0) };
            }

            return Expression::IndexAccess {
                object: Box::new(new_obj),
                index: Box::new(new_idx),
            };
        }
        let base_name = base_name.unwrap();
        let meta = self
            .array_map
            .get(&base_name)
            .cloned()
            .or_else(|| self.synthetic_arrays.get(&base_name).cloned());
        let meta = match meta {
            Some(m) => m,
            None => {
                let new_obj = self.rewrite_expression(object, prelude);
                let new_idx = self.rewrite_expression(index, prelude);
                return Expression::IndexAccess {
                    object: Box::new(new_obj),
                    index: Box::new(new_idx),
                };
            }
        };

        // Literal index?
        if let Some(literal) = as_literal_index(index) {
            self.order_read = true;
            let Some(slot_index) = literal_slot(&literal, meta.length) else {
                self.errors.push(Diagnostic::error(
                    format!(
                        "Index {} is out of range for FixedArray of length {}",
                        literal, meta.length
                    ),
                    self.current_stmt_loc.clone(),
                ));
                return Expression::BigIntLiteral { value: BigInt::from(0) };
            };
            let slot = meta.slot_names[slot_index].clone();
            return Expression::PropertyAccess { property: slot, source_location: None };
        }

        // Runtime index — rewrite sub-expressions, hoist if impure, build
        // nested ternary chain.
        let index_ref = self.rewrite_and_hoist_index(index, prelude);
        self.order_read = true;

        if meta.slot_is_array {
            self.errors.push(Diagnostic::error(
                "Runtime index access on a nested FixedArray is not supported",
                self.current_stmt_loc.clone(),
            ));
            return Expression::BigIntLiteral { value: BigInt::from(0) };
        }

        self.build_read_dispatch_ternary(&meta, &index_ref)
    }

    fn try_rewrite_read_as_statements(
        &mut self,
        init_expr: &Expression,
        target: &Expression,
        loc: &SourceLocation,
    ) -> Option<StmtForm> {
        let (object, index) = match init_expr {
            Expression::IndexAccess { object, index } => (object.as_ref(), index.as_ref()),
            _ => return None,
        };
        let base_name = self.try_resolve_array_base(object)?;
        let meta = self
            .array_map
            .get(&base_name)
            .cloned()
            .or_else(|| self.synthetic_arrays.get(&base_name).cloned())?;

        if as_literal_index(index).is_some() {
            return None;
        }
        if meta.slot_is_array {
            return None;
        }

        let mut prelude: Vec<Statement> = Vec::new();
        let index_ref = self.rewrite_and_hoist_index(index, &mut prelude);

        let n = meta.length;
        if n < 2 {
            let fallback_init = Expression::PropertyAccess {
                property: meta.slot_names[0].clone(),
                source_location: None,
            };
            return Some(StmtForm {
                prelude,
                fallback_init,
                dispatch: Vec::new(),
            });
        }

        // F-0168: only a dispatch compares the index, so the copy is made
        // only past the length-1 return above.
        let index_ref = self.hoist_if_names_target(index_ref, target, &mut prelude);

        let fallback_init = Expression::PropertyAccess {
            property: meta.slot_names[n - 1].clone(),
            source_location: None,
        };

        let mut tail_else: Option<Vec<Statement>> = None;
        let mut i = (n - 1) as isize - 1;
        while i >= 0 {
            let slot = &meta.slot_names[i as usize];
            let cond = Expression::BinaryExpr {
                operand_type: operand_slot(OperandType::Numeric), // D12 FE-F1: index vs a bigint literal
                op: BinaryOp::StrictEq,
                left: Box::new(index_ref.clone()),
                right: Box::new(Expression::BigIntLiteral { value: BigInt::from(i as i128) }),
                source_location: None,
            };
            let assign = Statement::Assignment {
                target: target.clone(),
                value: Expression::PropertyAccess {
                    property: slot.clone(),
                    source_location: None,
                },
                source_location: loc.clone(),
            };
            let if_stmt = Statement::IfStatement {
                condition: cond,
                then_branch: vec![assign],
                else_branch: tail_else.take(),
                source_location: loc.clone(),
            };
            tail_else = Some(vec![if_stmt]);
            i -= 1;
        }
        let dispatch = tail_else.unwrap_or_default();
        Some(StmtForm {
            prelude,
            fallback_init,
            dispatch,
        })
    }

    fn build_read_dispatch_ternary(
        &mut self,
        meta: &ArrayMeta,
        index_ref: &Expression,
    ) -> Expression {
        let mut chain = Expression::PropertyAccess {
            property: meta.slot_names[meta.length - 1].clone(),
            source_location: None,
        };
        let mut i = (meta.length - 1) as isize - 1;
        while i >= 0 {
            let slot = &meta.slot_names[i as usize];
            let cond = Expression::BinaryExpr {
                operand_type: operand_slot(OperandType::Numeric), // D12 FE-F1: index vs a bigint literal
                op: BinaryOp::StrictEq,
                left: Box::new(index_ref.clone()),
                right: Box::new(Expression::BigIntLiteral { value: BigInt::from(i as i128) }),
                source_location: None,
            };
            let branch = Expression::PropertyAccess {
                property: slot.clone(),
                source_location: None,
            };
            let ternary = Expression::TernaryExpr {
                condition: Box::new(cond),
                consequent: Box::new(branch),
                alternate: Box::new(chain),
            };
            chain = ternary;
            i -= 1;
        }
        chain
    }

    fn rewrite_array_write(
        &mut self,
        base_name: String,
        index: Expression,
        value: Expression,
        loc: SourceLocation,
    ) -> Vec<Statement> {
        let mut prelude: Vec<Statement> = Vec::new();
        let meta = match self.array_map.get(&base_name).cloned() {
            Some(m) => m,
            None => return Vec::new(),
        };

        // Source order is index THEN value, but the value is rewritten first
        // so hoisted names are allocated as before; for the N-048 order checks
        // the value's nested reads are judged as if the target index had
        // already been evaluated. The target index itself is evaluated first.
        self.order_effect = expr_has_effect(&index, self.contract);
        self.order_read = expr_has_read(&index);
        let rewritten_value = self.rewrite_expression(&value, &mut prelude);
        self.reset_order();
        let rewritten_index = self.rewrite_expression(&index, &mut prelude);

        if let Some(literal) = as_literal_index(&rewritten_index) {
            let Some(slot_index) = literal_slot(&literal, meta.length) else {
                self.errors.push(Diagnostic::error(
                    format!(
                        "Index {} is out of range for FixedArray of length {}",
                        literal, meta.length
                    ),
                    Some(loc.clone()),
                ));
                return prelude;
            };
            if meta.slot_is_array {
                self.errors.push(Diagnostic::error(
                    "Cannot assign to a nested FixedArray sub-array as a whole",
                    Some(loc.clone()),
                ));
                return prelude;
            }
            let slot = meta.slot_names[slot_index].clone();
            let mut out = prelude;
            out.push(Statement::Assignment {
                target: Expression::PropertyAccess { property: slot, source_location: None },
                value: rewritten_value,
                source_location: loc,
            });
            return out;
        }

        if meta.slot_is_array {
            self.errors.push(Diagnostic::error(
                "Runtime index assignment on a nested FixedArray is not supported",
                Some(loc),
            ));
            return prelude;
        }

        // A side-effecting value is hoisted to `__val_K` in front of the
        // dispatch, which reads a pure (unhoisted) index only afterwards: that
        // would move the value's effect ahead of the index read (N-048).
        if is_pure_reference(&rewritten_index) && expr_has_effect(&value, self.contract) {
            self.errors.push(Diagnostic::error(HOIST_ORDER_DIAGNOSTIC, Some(loc.clone())));
        }

        let index_ref = self.hoist_if_impure(rewritten_index, &mut prelude, HoistTag::Idx);
        let value_ref = self.hoist_if_impure(rewritten_value, &mut prelude, HoistTag::Val);
        let branches = self.build_write_dispatch_if(&meta, &index_ref, &value_ref, &loc);
        let mut out = prelude;
        out.push(branches);
        out
    }

    fn build_write_dispatch_if(
        &self,
        meta: &ArrayMeta,
        index_ref: &Expression,
        value_ref: &Expression,
        loc: &SourceLocation,
    ) -> Statement {
        let assert_false = Statement::ExpressionStatement {
            expression: Expression::CallExpr {
                callee: Box::new(Expression::Identifier {
                    name: "assert".to_string(),
                    source_location: None,
                }),
                args: vec![Expression::BoolLiteral { value: false }],
                asm_return_type: None,
            },
            source_location: loc.clone(),
        };
        let mut tail: Vec<Statement> = vec![assert_false];
        let mut i = (meta.length - 1) as isize;
        while i >= 0 {
            let slot = &meta.slot_names[i as usize];
            let cond = Expression::BinaryExpr {
                operand_type: operand_slot(OperandType::Numeric), // D12 FE-F1: index vs a bigint literal
                op: BinaryOp::StrictEq,
                left: Box::new(index_ref.clone()),
                right: Box::new(Expression::BigIntLiteral { value: BigInt::from(i as i128) }),
                source_location: None,
            };
            let branch_assign = Statement::Assignment {
                target: Expression::PropertyAccess {
                    property: slot.clone(),
                    source_location: None,
                },
                value: value_ref.clone(),
                source_location: loc.clone(),
            };
            let if_stmt = Statement::IfStatement {
                condition: cond,
                then_branch: vec![branch_assign],
                else_branch: Some(tail),
                source_location: loc.clone(),
            };
            tail = vec![if_stmt];
            i -= 1;
        }
        tail.into_iter().next().expect("non-empty tail")
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Try to resolve a fully-literal-indexed chain `self.grid[0][1]`
    /// into a flat synthetic leaf name `grid__0__1`.
    fn try_resolve_literal_index_chain(&mut self, expr: &Expression) -> ChainResolve {
        let mut literal_indices: Vec<BigInt> = Vec::new();
        let mut cursor = expr;
        loop {
            match cursor {
                Expression::IndexAccess { object, index } => {
                    let lit = match as_literal_index(index) {
                        Some(v) => v,
                        None => return ChainResolve::None,
                    };
                    literal_indices.push(lit);
                    cursor = object.as_ref();
                }
                _ => break,
            }
        }
        let root_name = match cursor {
            Expression::PropertyAccess { property, .. } => property.clone(),
            _ => return ChainResolve::None,
        };
        let root_meta = match self.array_map.get(&root_name).cloned() {
            Some(m) => m,
            None => return ChainResolve::None,
        };
        literal_indices.reverse();

        let mut meta = root_meta;
        for (level, idx) in literal_indices.iter().enumerate() {
            let Some(slot_index) = literal_slot(idx, meta.length) else {
                self.errors.push(Diagnostic::error(
                    format!(
                        "Index {} is out of range for FixedArray of length {}",
                        idx, meta.length
                    ),
                    self.current_stmt_loc.clone(),
                ));
                return ChainResolve::Error;
            };
            let slot = meta.slot_names[slot_index].clone();
            if level == literal_indices.len() - 1 {
                if meta.slot_is_array {
                    return ChainResolve::None;
                }
                return ChainResolve::Leaf(slot);
            }
            if !meta.slot_is_array {
                return ChainResolve::None;
            }
            meta = meta
                .nested
                .get(&slot)
                .cloned()
                .expect("nested meta must exist");
        }
        ChainResolve::None
    }

    /// If `obj` is a `self.<name>` access referring to a known top-level
    /// or synthetic-intermediate array property, return the base name.
    fn try_resolve_array_base(&self, obj: &Expression) -> Option<String> {
        match obj {
            Expression::PropertyAccess { property, .. }
                if self.array_map.contains_key(property)
                    || self.synthetic_arrays.contains_key(property) =>
            {
                Some(property.clone())
            }
            _ => None,
        }
    }

    /// F-0168: copy a bare identifier or property index into a fresh
    /// `__idx_K` when it names the target of a statement-form read. The
    /// fallback assignment writes the target before the dispatch compares the
    /// index, so `x = this.arr[x]` and `this.st = this.next[this.st]` would
    /// compare the overwritten value, and a shadowing `const x = this.arr[x]`
    /// the new binding. Mirrors the TS reference.
    fn hoist_if_names_target(
        &mut self,
        index_ref: Expression,
        target: &Expression,
        prelude: &mut Vec<Statement>,
    ) -> Expression {
        let same = match (&index_ref, target) {
            (Expression::Identifier { name: a, .. }, Expression::Identifier { name: b, .. }) => a == b,
            (
                Expression::PropertyAccess { property: a, .. },
                Expression::PropertyAccess { property: b, .. },
            ) => a == b,
            _ => false,
        };
        if !same {
            return index_ref;
        }
        let name = self.fresh_idx_name();
        let loc = self.current_stmt_loc.clone().unwrap_or_else(default_loc);
        prelude.push(Statement::VariableDecl {
            name: name.clone(),
            var_type: None,
            mutable: false,
            init: index_ref,
            source_location: loc,
        });
        Expression::Identifier { name, source_location: None }
    }

    fn hoist_if_impure(
        &mut self,
        expr: Expression,
        prelude: &mut Vec<Statement>,
        tag: HoistTag,
    ) -> Expression {
        if is_pure_reference(&expr) {
            return expr;
        }
        let name = match tag {
            HoistTag::Idx => self.fresh_idx_name(),
            HoistTag::Val => self.fresh_val_name(),
        };
        // N-393: the synthetic `__idx_K` / `__val_K` decl carries the original
        // statement's location, as TS pass 03b does, not a line-0 anchor.
        let loc = self.current_stmt_loc.clone().unwrap_or_else(default_loc);
        let decl = Statement::VariableDecl {
            name: name.clone(),
            var_type: None,
            mutable: false,
            init: expr,
            source_location: loc,
        };
        prelude.push(decl);
        Expression::Identifier { name, source_location: None }
    }
}

// ---------------------------------------------------------------------------
// Misc helpers
// ---------------------------------------------------------------------------

enum ElementsResult {
    None,
    Some(Vec<Expression>),
    Error,
}

enum ChainResolve {
    Leaf(String),
    Error,
    None,
}

enum HoistTag {
    Idx,
    Val,
}

struct StmtForm {
    prelude: Vec<Statement>,
    fallback_init: Expression,
    dispatch: Vec<Statement>,
}

/// F-0535: the literal is returned at full width. Narrowing it to i128 made a
/// wider literal "not a literal", so it skipped the range check and became a
/// runtime index whose read dispatch falls back to the last slot.
fn as_literal_index(expr: &Expression) -> Option<BigInt> {
    match expr {
        Expression::BigIntLiteral { value } => Some(value.clone()),
        Expression::UnaryExpr {
            op: UnaryOp::Neg,
            operand,
            ..
        } => {
            if let Expression::BigIntLiteral { value } = operand.as_ref() {
                Some(-value)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The slot number of a literal index, or None when it is out of range for an
/// array of `length`.
fn literal_slot(literal: &BigInt, length: usize) -> Option<usize> {
    use num_traits::ToPrimitive;
    literal.to_usize().filter(|i| *i < length)
}

/// N-048: the one diagnostic every tier emits when hoisting a computed
/// FixedArray index would reorder evaluation. Shared verbatim with the TS
/// reference.
const HOIST_ORDER_DIAGNOSTIC: &str = "FixedArray index would be evaluated out of source order: hoisting it \
would move it past an earlier side effect in the same statement, move \
its own side effect past an earlier read, or lift it out of a \
conditionally-evaluated operand of &&, || or ?:. Compute the index into \
a local variable in a separate statement first";

/// A call is treated as side-effecting unless its callee is a bare
/// identifier naming a built-in function. Method calls — output intrinsics and
/// inlined private methods, which may write state — count as effects.
///
/// F-0412: a bare identifier that names a private method is such a method
/// call (ANF lowering's `is_private_method` resolves it to the method before
/// any builtin), so it counts as an effect too, exactly like `self.name(..)`.
fn is_effectful_callee(callee: &Expression, contract: &ContractNode) -> bool {
    match callee {
        Expression::Identifier { name, .. } => contract.methods.iter().any(|m| {
            m.name == *name
                && m.name != "constructor"
                && !matches!(m.visibility, Visibility::Public)
        }),
        _ => true,
    }
}

/// Syntactic: does evaluating `expr` perform a side effect?
fn expr_has_effect(expr: &Expression, contract: &ContractNode) -> bool {
    let has = |e: &Expression| expr_has_effect(e, contract);
    match expr {
        Expression::IncrementExpr { .. } | Expression::DecrementExpr { .. } => true,
        Expression::CallExpr { callee, args, .. } => {
            is_effectful_callee(callee, contract) || args.iter().any(has)
        }
        Expression::BinaryExpr { left, right, .. } => {
            has(left) || has(right)
        }
        Expression::UnaryExpr { operand, .. } => has(operand),
        Expression::MemberExpr { object, .. } => has(object),
        Expression::TernaryExpr {
            condition,
            consequent,
            alternate,
        } => has(condition) || has(consequent) || has(alternate),
        Expression::IndexAccess { object, index } => {
            has(object) || has(index)
        }
        Expression::ArrayLiteral { elements } => elements.iter().any(has),
        _ => false,
    }
}

/// Syntactic: does evaluating `expr` read a non-literal value?
fn expr_has_read(expr: &Expression) -> bool {
    match expr {
        Expression::Identifier { .. } | Expression::PropertyAccess { .. } => true,
        Expression::CallExpr { args, .. } => args.iter().any(expr_has_read),
        Expression::BinaryExpr { left, right, .. } => expr_has_read(left) || expr_has_read(right),
        Expression::UnaryExpr { operand, .. }
        | Expression::IncrementExpr { operand, .. }
        | Expression::DecrementExpr { operand, .. } => expr_has_read(operand),
        Expression::MemberExpr { object, .. } => expr_has_read(object),
        Expression::TernaryExpr {
            condition,
            consequent,
            alternate,
        } => expr_has_read(condition) || expr_has_read(consequent) || expr_has_read(alternate),
        Expression::IndexAccess { object, index } => expr_has_read(object) || expr_has_read(index),
        Expression::ArrayLiteral { elements } => elements.iter().any(expr_has_read),
        _ => false,
    }
}

fn is_pure_reference(expr: &Expression) -> bool {
    match expr {
        Expression::Identifier { .. }
        | Expression::BigIntLiteral { .. }
        | Expression::BoolLiteral { .. }
        | Expression::ByteStringLiteral { .. }
        | Expression::PropertyAccess { .. } => true,
        Expression::UnaryExpr {
            op: UnaryOp::Neg,
            operand,
            ..
        } => matches!(operand.as_ref(), Expression::BigIntLiteral { .. }),
        _ => false,
    }
}

fn default_loc() -> SourceLocation {
    SourceLocation {
        file: "<synthetic>".to_string(),
        line: 0,
        column: 0,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frontend::parser;

    fn parse_contract(source: &str) -> ContractNode {
        let res = parser::parse_source(source, Some("t.runar.ts"));
        assert!(
            res.errors.is_empty(),
            "parse errors: {:?}",
            res.error_strings()
        );
        res.contract.expect("contract")
    }

    fn expand_source(source: &str) -> ExpandResult {
        let c = parse_contract(source);
        expand_fixed_arrays(&c)
    }

    const BASIC_ARRAY: &str = r#"
class Boardy extends StatefulSmartContract {
  board: FixedArray<bigint, 3> = [0n, 0n, 0n];

  constructor() {
    super();
  }

  public setZero(v: bigint) {
    this.board[0] = v;
    assert(true);
  }

  public setRuntime(idx: bigint, v: bigint) {
    this.board[idx] = v;
    assert(true);
  }
}
"#;

    const NESTED_ARRAY: &str = r#"
class Grid extends StatefulSmartContract {
  g: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [0n, 0n]];

  constructor() {
    super();
  }

  public tick(v: bigint) {
    this.g[0][1] = v;
    assert(true);
  }
}
"#;

    const OUT_OF_RANGE_LIT: &str = r#"
class Oor extends StatefulSmartContract {
  board: FixedArray<bigint, 3> = [0n, 0n, 0n];

  constructor() {
    super();
  }

  public bad() {
    this.board[5] = 9n;
    assert(true);
  }
}
"#;

    const BAD_LENGTH_INIT: &str = r#"
class BadInit extends StatefulSmartContract {
  board: FixedArray<bigint, 3> = [0n, 0n];

  constructor() {
    super();
  }

  public m() {
    assert(true);
  }
}
"#;

    const SIDE_EFFECT_INDEX: &str = r#"
class SE extends StatefulSmartContract {
  board: FixedArray<bigint, 3> = [0n, 0n, 0n];

  constructor() {
    super();
  }

  public doStuff(base: bigint) {
    this.board[base + 1n] = 5n;
    assert(true);
  }
}
"#;

    fn find_method_body<'a>(c: &'a ContractNode, name: &str) -> &'a Vec<Statement> {
        &c.methods
            .iter()
            .find(|m| m.name == name)
            .expect("method")
            .body
    }

    // -----------------------------------------------------------------------
    // Property expansion
    // -----------------------------------------------------------------------

    #[test]
    fn expands_flat_fixed_array_into_three_scalars() {
        let res = expand_source(BASIC_ARRAY);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let names: Vec<&str> = res.contract.properties.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["board__0", "board__1", "board__2"]);
        for p in &res.contract.properties {
            assert!(matches!(
                &p.prop_type,
                TypeNode::Primitive(PrimitiveTypeName::Bigint)
            ));
        }
    }

    #[test]
    fn distributes_array_literal_initializers() {
        let src = r#"
class Init extends StatefulSmartContract {
  board: FixedArray<bigint, 3> = [1n, 2n, 3n];
  constructor() { super(); }
  public m() { assert(true); }
}
"#;
        let res = expand_source(src);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let vals: Vec<i128> = res
            .contract
            .properties
            .iter()
            .map(|p| match &p.initializer {
                Some(Expression::BigIntLiteral { value }) => {
                    use num_traits::ToPrimitive;
                    value.to_i128().unwrap_or(-1)
                }
                _ => -1,
            })
            .collect();
        assert_eq!(vals, vec![1, 2, 3]);
    }

    #[test]
    fn rejects_initializer_length_mismatch() {
        let res = expand_source(BAD_LENGTH_INIT);
        assert!(res.errors.iter().any(|e| e.format_message().contains("does not match")));
    }

    #[test]
    fn expands_nested_fixed_array_recursively() {
        let res = expand_source(NESTED_ARRAY);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let names: Vec<&str> = res.contract.properties.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["g__0__0", "g__0__1", "g__1__0", "g__1__1"]
        );
    }

    // -----------------------------------------------------------------------
    // Literal index access
    // -----------------------------------------------------------------------

    #[test]
    fn rewrites_literal_index_write_to_direct_member() {
        let res = expand_source(BASIC_ARRAY);
        assert!(res.errors.is_empty());
        let body = find_method_body(&res.contract, "setZero");
        let assign = body.iter().find_map(|s| match s {
            Statement::Assignment { target, .. } => Some(target),
            _ => None,
        });
        let target = assign.expect("assignment");
        match target {
            Expression::PropertyAccess { property, .. } => assert_eq!(property, "board__0"),
            _ => panic!("expected property_access"),
        }
    }

    #[test]
    fn errors_on_out_of_range_literal_index() {
        let res = expand_source(OUT_OF_RANGE_LIT);
        assert!(res.errors.iter().any(|e| e.format_message().contains("out of range")));
    }

    // -----------------------------------------------------------------------
    // Runtime index write
    // -----------------------------------------------------------------------

    #[test]
    fn rewrites_runtime_index_write_to_if_chain() {
        let res = expand_source(BASIC_ARRAY);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let body = find_method_body(&res.contract, "setRuntime");
        let first = &body[0];
        assert!(matches!(first, Statement::IfStatement { .. }));
        // Walk else chain; expect 3 branches ending in assert(false).
        let mut node: Option<&Statement> = Some(first);
        let mut branches = 0;
        while let Some(Statement::IfStatement { else_branch, .. }) = node {
            branches += 1;
            node = else_branch.as_ref().and_then(|list| list.first());
        }
        assert_eq!(branches, 3);
    }

    #[test]
    fn hoists_impure_index_expressions() {
        let res = expand_source(SIDE_EFFECT_INDEX);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let body = find_method_body(&res.contract, "doStuff");
        let first = &body[0];
        match first {
            Statement::VariableDecl { name, .. } => assert!(name.starts_with("__idx_")),
            _ => panic!("expected variable_decl for hoisted idx"),
        }
    }

    // -----------------------------------------------------------------------
    // Runtime index read (statement form)
    // -----------------------------------------------------------------------

    #[test]
    fn runtime_index_read_statement_form() {
        let src = r#"
class R extends StatefulSmartContract {
  board: FixedArray<bigint, 3> = [0n, 0n, 0n];
  constructor() { super(); }
  public m(idx: bigint) {
    const v = this.board[idx];
    assert(v == 0n);
  }
}
"#;
        let res = expand_source(src);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        let body = find_method_body(&res.contract, "m");
        match &body[0] {
            Statement::VariableDecl { name, init, .. } => {
                assert_eq!(name, "v");
                match init {
                    Expression::PropertyAccess { property, .. } => assert_eq!(property, "board__2"),
                    _ => panic!("expected fallback property access"),
                }
            }
            _ => panic!("expected variable_decl"),
        }
        let second = &body[1];
        let mut node: Option<&Statement> = Some(second);
        let mut branches = 0;
        while let Some(Statement::IfStatement { else_branch, .. }) = node {
            branches += 1;
            node = else_branch.as_ref().and_then(|list| list.first());
        }
        assert_eq!(branches, 2);
    }

    // -----------------------------------------------------------------------
    // Synthetic-array chain
    // -----------------------------------------------------------------------

    #[test]
    fn attaches_single_element_chain_on_flat_leaves() {
        let res = expand_source(BASIC_ARRAY);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        for (i, p) in res.contract.properties.iter().enumerate() {
            let chain = p.synthetic_array_chain.as_ref().expect("chain");
            assert_eq!(chain.len(), 1);
            assert_eq!(chain[0].base, "board");
            assert_eq!(chain[0].index, i);
            assert_eq!(chain[0].length, 3);
        }
    }

    #[test]
    fn attaches_two_element_chain_on_2d_leaves() {
        let res = expand_source(NESTED_ARRAY);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        // Leaves in order: g__0__0, g__0__1, g__1__0, g__1__1
        let expected = [
            ("g__0__0", 0usize, 0usize),
            ("g__0__1", 0usize, 1usize),
            ("g__1__0", 1usize, 0usize),
            ("g__1__1", 1usize, 1usize),
        ];
        for (prop, (name, outer, inner)) in res.contract.properties.iter().zip(expected.iter()) {
            assert_eq!(prop.name, *name);
            let chain = prop.synthetic_array_chain.as_ref().expect("chain");
            assert_eq!(chain.len(), 2);
            assert_eq!(chain[0].base, "g");
            assert_eq!(chain[0].index, *outer);
            assert_eq!(chain[0].length, 2);
            assert_eq!(chain[1].base, format!("g__{}", outer));
            assert_eq!(chain[1].index, *inner);
            assert_eq!(chain[1].length, 2);
        }
    }

    #[test]
    fn attaches_three_element_chain_on_3d_leaves() {
        let src = r#"
class Cube extends StatefulSmartContract {
  c: FixedArray<FixedArray<FixedArray<bigint, 2>, 2>, 2> = [
    [[0n, 0n], [0n, 0n]],
    [[0n, 0n], [0n, 0n]]
  ];
  constructor() { super(); }
  public m() { assert(true); }
}
"#;
        let res = expand_source(src);
        assert!(res.errors.is_empty(), "errors: {:?}", res.errors);
        assert_eq!(res.contract.properties.len(), 8);
        let leaf = res
            .contract
            .properties
            .iter()
            .find(|p| p.name == "c__1__0__1")
            .expect("leaf");
        let chain = leaf.synthetic_array_chain.as_ref().expect("chain");
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0].base, "c");
        assert_eq!(chain[0].index, 1);
        assert_eq!(chain[0].length, 2);
        assert_eq!(chain[1].base, "c__1");
        assert_eq!(chain[1].index, 0);
        assert_eq!(chain[1].length, 2);
        assert_eq!(chain[2].base, "c__1__0");
        assert_eq!(chain[2].index, 1);
        assert_eq!(chain[2].length, 2);
    }
}

/// The `source_location` every `Statement` variant carries (R-137).
fn statement_location(stmt: &Statement) -> Option<SourceLocation> {
    let loc = match stmt {
        Statement::VariableDecl { source_location, .. }
        | Statement::Assignment { source_location, .. }
        | Statement::IfStatement { source_location, .. }
        | Statement::ForStatement { source_location, .. }
        | Statement::ReturnStatement { source_location, .. }
        | Statement::ExpressionStatement { source_location, .. } => source_location,
    };
    Some(loc.clone())
}
