//! F-0935 (warning): a key listed twice in one `checkMultiSig` key list.
//!
//! OP_CHECKMULTISIG treats every entry of the list as a separate key, so the
//! holder of a key listed twice can supply two of the required signatures. This
//! can be meant (a weighted signer), so it is a warning. Port of
//! `packages/runar-compiler/src/passes/multisig-repeated-key.ts`; see its header
//! for what the rule does not follow.

use std::collections::{HashMap, HashSet};

use super::ast::{ContractNode, Expression, Statement};

/// F-0935: the shared warning text.
pub fn repeated_multi_sig_key_message(method: &str, key: &str) -> String {
    format!(
        "checkMultiSig() in method '{method}' lists the key '{key}' more than once; each listing counts as a \
         separate key, so the holder of that key can supply more than one of the required signatures"
    )
}

/// What names a key: the first text is equal for equal keys, the second is shown.
fn key_of(e: &Expression) -> Option<(String, String)> {
    match e {
        Expression::Identifier { name, .. } => Some((format!("local {name}"), name.clone())),
        Expression::PropertyAccess { property, .. } => {
            Some((format!("this {property}"), property.clone()))
        }
        Expression::ByteStringLiteral { value, .. } => {
            let v = value.to_lowercase();
            Some((format!("hex {v}"), v))
        }
        Expression::IndexAccess { object, index } => {
            let (id, shown) = key_of(object)?;
            match index.as_ref() {
                Expression::BigIntLiteral { value, .. } => {
                    Some((format!("{id}[{value}]"), format!("{shown}[{value}]")))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// An ordered set of array literals, by identity (their address): `k = k` or
/// `c ? k : k` must not grow it.
#[derive(Default)]
struct LiteralSet<'a> {
    items: Vec<&'a [Expression]>,
    seen: HashSet<*const Expression>,
}

impl<'a> LiteralSet<'a> {
    /// True when `keys` is new. An empty list has no key to repeat.
    fn add(&mut self, keys: &'a [Expression]) -> bool {
        let new = !keys.is_empty() && self.seen.insert(keys.as_ptr());
        if new {
            self.items.push(keys);
        }
        new
    }
}

struct Walk<'a> {
    method: &'a str,
    /// Every array literal a local was given so far.
    lists: HashMap<&'a str, LiteralSet<'a>>,
    /// The literals already checked in this method.
    checked: LiteralSet<'a>,
    out: Vec<String>,
}

/// The F-0935 warning texts of a contract, in source order.
pub fn repeated_multi_sig_key_warnings(contract: &ContractNode) -> Vec<String> {
    let mut w = Walk {
        method: "",
        lists: HashMap::new(),
        checked: LiteralSet::default(),
        out: Vec::new(),
    };
    for m in &contract.methods {
        w.method = &m.name;
        w.lists.clear();
        w.checked = LiteralSet::default();
        w.stmts(&m.body);
    }
    w.out
}

impl<'a> Walk<'a> {
    fn collect(&self, e: &'a Expression, into: &mut LiteralSet<'a>) {
        match e {
            Expression::ArrayLiteral { elements } => {
                into.add(elements);
            }
            Expression::Identifier { name, .. } => {
                if let Some(from) = self.lists.get(name.as_str()) {
                    from.items.iter().for_each(|keys| {
                        into.add(keys);
                    });
                }
            }
            Expression::TernaryExpr {
                consequent,
                alternate,
                ..
            } => {
                self.collect(consequent, into);
                self.collect(alternate, into);
            }
            _ => {}
        }
    }

    fn give(&mut self, name: &'a str, value: &'a Expression) {
        // Taken out while it is filled: reading `name` itself then adds nothing.
        let mut into = self.lists.remove(name).unwrap_or_default();
        self.collect(value, &mut into);
        self.lists.insert(name, into);
    }

    fn check(&mut self, keys: &[Expression]) {
        let mut seen: HashSet<String> = HashSet::new();
        for (id, shown) in keys.iter().filter_map(key_of) {
            if seen.insert(id) {
                continue;
            }
            let text = repeated_multi_sig_key_message(self.method, &shown);
            if !self.out.contains(&text) {
                self.out.push(text);
            }
        }
    }

    fn stmts(&mut self, list: &'a [Statement]) {
        for st in list {
            match st {
                Statement::VariableDecl { name, init, .. } => {
                    self.expr(init);
                    self.give(name, init);
                }
                Statement::Assignment { target, value, .. } => {
                    self.expr(value);
                    if let Expression::Identifier { name, .. } = target {
                        self.give(name, value);
                    }
                }
                Statement::IfStatement {
                    condition,
                    then_branch,
                    else_branch,
                    ..
                } => {
                    self.expr(condition);
                    self.stmts(then_branch);
                    if let Some(e) = else_branch {
                        self.stmts(e);
                    }
                }
                Statement::ForStatement { body, .. } => self.stmts(body),
                Statement::ReturnStatement { value, .. } => {
                    if let Some(v) = value {
                        self.expr(v);
                    }
                }
                Statement::ExpressionStatement { expression, .. } => self.expr(expression),
            }
        }
    }

    fn expr(&mut self, e: &'a Expression) {
        match e {
            Expression::CallExpr { callee, args, .. } => {
                self.expr(callee);
                args.iter().for_each(|a| self.expr(a));
                let named = matches!(callee.as_ref(), Expression::Identifier { name, .. } if name == "checkMultiSig");
                if named && args.len() == 2 {
                    let mut found = LiteralSet::default();
                    self.collect(&args[1], &mut found);
                    for keys in found.items {
                        if self.checked.add(keys) {
                            self.check(keys);
                        }
                    }
                }
            }
            Expression::BinaryExpr { left, right, .. } => {
                self.expr(left);
                self.expr(right);
            }
            Expression::UnaryExpr { operand, .. }
            | Expression::IncrementExpr { operand, .. }
            | Expression::DecrementExpr { operand, .. } => self.expr(operand),
            Expression::TernaryExpr {
                condition,
                consequent,
                alternate,
            } => {
                self.expr(condition);
                self.expr(consequent);
                self.expr(alternate);
            }
            Expression::IndexAccess { object, index } => {
                self.expr(object);
                self.expr(index);
            }
            Expression::MemberExpr { object, .. } => self.expr(object),
            Expression::ArrayLiteral { elements } => elements.iter().for_each(|el| self.expr(el)),
            _ => {}
        }
    }
}
