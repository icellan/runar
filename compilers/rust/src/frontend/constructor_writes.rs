//! Statements in a constructor body, or in a `.runar.go` / `.runar.rs` `init()`, that
//! no compiled contract would carry.
//!
//! The constructor body is not compiled into the locking script. One statement in
//! it sets a value: a top-level `this.p = x`, where `x` is a constructor
//! parameter, which gives `p` its deploy-time slot. Every other write used to
//! vanish without a word: `c: bigint = 0n` with `this.c = 5n` in the constructor
//! deployed 0, and `if (c > 5n) { c = 5n; } this.c = c;` deployed the argument
//! unclamped.
//!
//! `find_ignored_constructor_writes` returns every such write, following calls to
//! the contract's own methods. A bare name counts as a write when it is a
//! parameter or a property (`.runar.sol` writes `c++` for `this.c++`) and no local
//! of that name is in scope. A property that has no initializer and is never
//! assigned a parameter is left out for its top-level writes: the "has no
//! deploy-time value" check already refuses it.
//!
//! An output intrinsic (`this.addOutput(...)`) reached from the constructor is
//! reported too: the constructor adds no output.
//!
//! An `assert` reached from the constructor is reported too: it does not check the
//! deployment arguments.
//!
//! A call to any other built-in is reported too, whether or not its value is used:
//! `safediv(1n, k)` looks like a zero check and checks nothing.
//!
//! The rule and the sentences are identical in all seven tiers.

use std::collections::{HashMap, HashSet};

use super::ast::{ContractNode, Expression, SourceLocation, Statement};

/// A statement in `init()` other than `property = value`.
pub const INIT_STATEMENT_MESSAGE: &str = "init() may contain only 'property = value' assignments to declared properties; \
     any other statement in it would be ignored";

/// An exported `Init()` without parameters in `.runar.go`. It lowers to the name of
/// the `init()` hook and would be consumed as one, not kept as a public method (F-0093).
pub const INIT_EXPORTED_MESSAGE: &str = "exported Init() is not the property-initializer hook: name it init() (unexported) to set \
     property defaults, or give it parameters to make it a public method";

fn ignored_constructor_write_message(name: &str) -> String {
    format!(
        "The constructor's write to '{}' would be ignored: the constructor body is not compiled into the locking script, \
         and only a top-level assignment of a constructor parameter to a property sets a value. \
         Give the property a literal initializer, or pass the value as a constructor argument.",
        name
    )
}

const IGNORED_CONSTRUCTOR_ASSERT_MESSAGE: &str = "The constructor's assert would be ignored: the constructor body is not compiled into the locking script, so it d\
    oes not check the deployment arguments. Check them before deploying, or assert the condition in a public method.";

fn ignored_constructor_output_message(name: &str) -> String {
    format!(
        "The constructor's call to '{}' would be ignored: the constructor body is not compiled into the locking script, \
         so it cannot add an output. Add the output in a public method.",
        name
    )
}

fn ignored_constructor_call_message(name: &str) -> String {
    format!(
        "The constructor's call to '{}' would be ignored: the constructor body is not compiled into the locking script, \
         so the call has no effect. Compute or check the value before deploying, or make the call in a public method.",
        name
    )
}

type Names<'a> = HashSet<&'a str>;

struct Finder<'a> {
    params: Names<'a>,
    initialized: Names<'a>,
    /// Properties a top-level statement assigns a parameter to.
    param_fed: Names<'a>,
    methods: HashMap<&'a str, &'a [Statement]>,
    /// (message, location)
    out: Vec<(String, SourceLocation)>,
    /// (called own method, location of the constructor statement that reaches it)
    calls: Vec<(&'a str, SourceLocation)>,
    /// Set while a called method is walked: its writes are reported at the call.
    call_loc: Option<SourceLocation>,
}

/// `(message, location)` of every constructor statement that would be ignored.
pub fn find_ignored_constructor_writes(contract: &ContractNode) -> Vec<(String, SourceLocation)> {
    let ctor = &contract.constructor;
    let mut f = Finder {
        params: ctor.params.iter().map(|p| p.name.as_str()).collect(),
        initialized: contract
            .properties
            .iter()
            .filter(|p| p.initializer.is_some())
            .map(|p| p.name.as_str())
            .collect(),
        param_fed: HashSet::new(),
        methods: contract.methods.iter().map(|m| (m.name.as_str(), m.body.as_slice())).collect(),
        out: Vec::new(),
        calls: Vec::new(),
        call_loc: None,
    };
    for s in &ctor.body {
        if let Statement::Assignment { target: Expression::PropertyAccess { property, .. }, value, .. } = s {
            if f.is_param(value, &f.params) {
                f.param_fed.insert(property);
            }
        }
    }

    let mut names = f.params.clone();
    names.extend(contract.properties.iter().map(|p| p.name.as_str()));
    f.block(&ctor.body, &names, true);

    let mut visited: Names = HashSet::new();
    let mut i = 0;
    while i < f.calls.len() {
        let (name, loc) = f.calls[i].clone();
        i += 1;
        if !visited.insert(name) {
            continue;
        }
        f.call_loc = Some(loc);
        let body = f.methods[name];
        f.block(body, &HashSet::new(), false);
    }
    f.out
}

impl<'a> Finder<'a> {
    /// `e` is a bare constructor parameter that no local shadows.
    fn is_param(&self, e: &Expression, in_scope: &Names<'a>) -> bool {
        matches!(e, Expression::Identifier { name, .. }
            if self.params.contains(name.as_str()) && in_scope.contains(name.as_str()))
    }

    fn at(&self, loc: &SourceLocation) -> SourceLocation {
        self.call_loc.as_ref().unwrap_or(loc).clone()
    }

    fn write(&mut self, target: &Expression, names: &Names<'a>, loc: &SourceLocation) {
        let mut t = target;
        while let Expression::IndexAccess { object, .. } = t {
            t = object;
        }
        let name = match t {
            Expression::PropertyAccess { property, .. } => property,
            Expression::Identifier { name, .. } if names.contains(name.as_str()) => name,
            _ => return,
        };
        self.out.push((ignored_constructor_write_message(name), self.at(loc)));
    }

    fn expr(&mut self, e: &Expression, names: &Names<'a>, loc: &SourceLocation) {
        match e {
            Expression::IncrementExpr { operand, .. } | Expression::DecrementExpr { operand, .. } => {
                self.write(operand, names, loc);
                self.expr(operand, names, loc);
            }
            Expression::BinaryExpr { left, right, .. } => {
                self.expr(left, names, loc);
                self.expr(right, names, loc);
            }
            Expression::UnaryExpr { operand, .. } => self.expr(operand, names, loc),
            Expression::CallExpr { callee, args, .. } => {
                if let Expression::Identifier { name, .. }
                | Expression::PropertyAccess { property: name, .. }
                | Expression::MemberExpr { property: name, .. } = callee.as_ref()
                {
                    // A bare super(...) runs no method of the contract.
                    let base_call = matches!(callee.as_ref(), Expression::Identifier { name, .. } if name == "super");
                    if let (false, Some((&method, _))) = (base_call, self.methods.get_key_value(name.as_str())) {
                        self.calls.push((method, self.at(loc)));
                    }
                }
                if let Expression::PropertyAccess { property, .. } | Expression::MemberExpr { property, .. } = callee.as_ref() {
                    if matches!(property.as_str(), "addOutput" | "addRawOutput" | "addDataOutput") {
                        self.out.push((ignored_constructor_output_message(property), self.at(loc)));
                    }
                }
                let builtin = match callee.as_ref() {
                    Expression::Identifier { name, .. } if name != "super" && name != "assert" => Some(name),
                    Expression::PropertyAccess { property, .. } | Expression::MemberExpr { property, .. }
                        if property == "getStateScript" => Some(property),
                    _ => None,
                };
                if let Some(name) = builtin.filter(|n| !self.methods.contains_key(n.as_str())) {
                    self.out.push((ignored_constructor_call_message(name), self.at(loc)));
                }
                if matches!(callee.as_ref(), Expression::Identifier { name, .. } if name == "assert") {
                    self.out.push((IGNORED_CONSTRUCTOR_ASSERT_MESSAGE.to_string(), self.at(loc)));
                }
                self.expr(callee, names, loc);
                for a in args {
                    self.expr(a, names, loc);
                }
            }
            Expression::MemberExpr { object, .. } => self.expr(object, names, loc),
            Expression::TernaryExpr { condition, consequent, alternate } => {
                self.expr(condition, names, loc);
                self.expr(consequent, names, loc);
                self.expr(alternate, names, loc);
            }
            Expression::IndexAccess { object, index } => {
                self.expr(object, names, loc);
                self.expr(index, names, loc);
            }
            Expression::ArrayLiteral { elements, .. } => {
                for el in elements {
                    self.expr(el, names, loc);
                }
            }
            _ => {}
        }
    }

    fn statement(&mut self, stmt: &Statement, names: &Names<'a>, top: bool) {
        match stmt {
            Statement::VariableDecl { init, source_location, .. } => self.expr(init, names, source_location),
            Statement::Assignment { target, value, source_location } => {
                let handled = match target {
                    Expression::PropertyAccess { property, .. } if top => {
                        self.is_param(value, names)
                            || (!self.initialized.contains(property.as_str())
                                && !self.param_fed.contains(property.as_str()))
                    }
                    _ => false,
                };
                if !handled {
                    self.write(target, names, source_location);
                }
                // A call as the target (`abs(a) = 5n`) is refused by the type checker.
                if !matches!(target, Expression::CallExpr { .. }) {
                    self.expr(target, names, source_location);
                }
                self.expr(value, names, source_location);
            }
            Statement::IfStatement { condition, then_branch, else_branch, source_location } => {
                self.expr(condition, names, source_location);
                self.block(then_branch, names, false);
                if let Some(e) = else_branch {
                    self.block(e, names, false);
                }
            }
            Statement::ForStatement { init, condition, update, body, source_location } => {
                let mut inner = names.clone();
                if let Statement::VariableDecl { name, init: init_expr, .. } = init.as_ref() {
                    self.expr(init_expr, names, source_location);
                    inner.remove(name.as_str());
                }
                self.expr(condition, &inner, source_location);
                self.statement(update, &inner, false);
                self.block(body, &inner, false);
            }
            Statement::ReturnStatement { value, source_location } => {
                if let Some(v) = value {
                    self.expr(v, names, source_location);
                }
            }
            Statement::ExpressionStatement { expression, source_location } => {
                self.expr(expression, names, source_location);
            }
        }
    }

    fn block(&mut self, stmts: &[Statement], names: &Names<'a>, top: bool) {
        let mut scope = names.clone();
        for stmt in stmts {
            self.statement(stmt, &scope, top);
            if let Statement::VariableDecl { name, .. } = stmt {
                scope.remove(name.as_str());
            }
        }
    }
}
