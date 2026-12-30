//! `native_contract!`: a contract as native Rust whose operators follow Script
//! (F-0199). See `packages/runar-rs/src/script_operators.rs` for the runtime.

use proc_macro2::{Punct, Spacing, Span, TokenStream, TokenTree};
use quote::{format_ident, quote, ToTokens};
use syn::parse::{Parse, ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit_mut::{self, VisitMut};
use syn::{parse_quote, BinOp, Expr, Token, UnOp};

/// `$crate` of the calling crate, then a `mod` item.
struct Input {
    krate: TokenStream,
    attrs: Vec<syn::Attribute>,
    vis: syn::Visibility,
    ident: syn::Ident,
    body: Option<TokenStream>,
}

impl Parse for Input {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let krate;
        syn::parenthesized!(krate in input);
        let krate = krate.parse()?;
        let attrs = input.call(syn::Attribute::parse_outer)?;
        let vis = input.parse()?;
        input.parse::<Token![mod]>()?;
        let ident = input.parse()?;
        let body = if input.peek(Token![;]) {
            input.parse::<Token![;]>()?;
            None
        } else {
            let content;
            syn::braced!(content in input);
            Some(content.parse()?)
        };
        Ok(Input { krate, attrs, vis, ident, body })
    }
}

pub fn expand(input: TokenStream) -> syn::Result<TokenStream> {
    let Input { krate, mut attrs, vis, ident, body } = syn::parse2(input)?;
    let mut track = TokenStream::new();
    let source = match body {
        Some(tokens) => tokens,
        None => {
            let at = attrs.iter().position(|a| a.path().is_ident("path")).ok_or_else(|| {
                syn::Error::new(ident.span(), "write #[path = \"MyContract.runar.rs\"] mod contract;")
            })?;
            let lit: syn::LitStr = match attrs.remove(at).meta {
                syn::Meta::NameValue(syn::MetaNameValue {
                    value: Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }), ..
                }) => s,
                other => return Err(syn::Error::new_spanned(other, "expected #[path = \"...\"]")),
            };
            let fail = |e: String| syn::Error::new(lit.span(), e);
            let caller = lit
                .span()
                .unwrap()
                .local_file()
                .ok_or_else(|| fail("cannot tell which file this is in, so the path has no base".into()))?;
            let file = caller.parent().unwrap_or(std::path::Path::new("")).join(lit.value());
            let file = file.canonicalize().map_err(|e| fail(format!("{}: {e}", file.display())))?;
            let text = std::fs::read_to_string(&file).map_err(|e| fail(format!("{}: {e}", file.display())))?;
            let name = file.to_str().ok_or_else(|| fail("the path is not UTF-8".into()))?;
            // Makes cargo rebuild when the contract changes.
            track = quote! { const _: &str = ::core::include_str!(#name); };
            text.parse().map_err(|e| fail(format!("{name}: {e}")))?
        }
    };

    let mut file: syn::File = syn::parse2(mark_tildes(source))?;
    let rt = quote! { #krate::script_operators };
    let mut contracts = Vec::new();
    let mut structs = Vec::new();
    for item in file.items.iter_mut() {
        let syn::Item::Struct(s) = item else { continue };
        if let Some(at) = s.attrs.iter().position(is_contract_attr) {
            s.attrs.remove(at);
            contracts.push((s.ident.clone(), crate::mutable_named_fields(&s.fields)));
            structs.push(crate::expand_struct(s.clone(), &rt));
            *item = syn::Item::Verbatim(TokenStream::new());
        }
    }
    if contracts.is_empty() {
        return Err(syn::Error::new(ident.span(), "no #[runar::contract] struct in this module"));
    }

    let mut rewrite = Rewrite { rt: rt.clone(), error: None };
    rewrite.visit_file_mut(&mut file);
    if let Some(e) = rewrite.error {
        return Err(e);
    }
    for item in file.items.iter_mut() {
        if let syn::Item::Impl(imp) = item {
            if let Some((_, state)) = contracts.iter().find(|(name, _)| imp.self_ty.to_token_stream().to_string() == name.to_string()) {
                if imp.trait_.is_none() {
                    wrap_public_methods(imp, state, &rt)?;
                }
            }
        }
    }
    let items = file.items;
    Ok(quote! {
        #(#attrs)*
        #[allow(unused_parens)]
        #vis mod #ident {
            #track
            #(#items)*
            #(#structs)*
        }
    })
}

pub fn is_contract_attr(a: &syn::Attribute) -> bool {
    a.path().segments.last().is_some_and(|s| {
        ["contract", "stateful_contract", "unsafe_contract"].iter().any(|n| s.ident == n)
    })
}

/// `~` is a Rust token but not a Rust operator. Rúnar's is bitwise NOT, so it
/// becomes `!!!!`, which no contract writes, until the rewrite sees it.
fn mark_tildes(tokens: TokenStream) -> TokenStream {
    tokens
        .into_iter()
        .flat_map(|t| match t {
            TokenTree::Punct(p) if p.as_char() == '~' => (0..4)
                .map(|_| {
                    let mut bang = Punct::new('!', Spacing::Alone);
                    bang.set_span(p.span());
                    TokenTree::Punct(bang)
                })
                .collect(),
            TokenTree::Group(g) => {
                let mut inner = proc_macro2::Group::new(g.delimiter(), mark_tildes(g.stream()));
                inner.set_span(g.span());
                vec![TokenTree::Group(inner)]
            }
            t => vec![t],
        })
        .collect()
}

/// The text `assert!` would print for its operands. A token stream prints a
/// prefix operator as `& x`.
fn assertion_text(tokens: TokenStream) -> String {
    let text = unmark_tildes(tokens).to_string();
    let mut out = String::new();
    let mut prefix = false;
    for c in text.trim_end().trim_end_matches(',').chars() {
        if c == ' ' && prefix {
            prefix = false;
            continue;
        }
        let before = out.trim_end().chars().last();
        let doubled = out.ends_with(c); // `&&`
        prefix = "&!-*~".contains(c) && !doubled && before.is_none_or(|b| "([{,;=<>&|!+-*/%^~".contains(b));
        out.push(c);
    }
    out
}

/// An assertion's operands as the contract wrote them.
fn unmark_tildes(tokens: TokenStream) -> TokenStream {
    let mut out: Vec<TokenTree> = Vec::new();
    for t in tokens {
        out.push(match t {
            TokenTree::Group(g) => TokenTree::Group(proc_macro2::Group::new(g.delimiter(), unmark_tildes(g.stream()))),
            t => t,
        });
        let marks = out.iter().rev().take_while(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == '!')).count();
        if marks == 4 {
            out.truncate(out.len() - 4);
            out.push(TokenTree::Punct(Punct::new('~', Spacing::Alone)));
        }
    }
    out.into_iter().collect()
}

fn tilde_operand(e: &Expr) -> Option<Expr> {
    let mut e = e;
    for _ in 0..4 {
        match e {
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => e = &u.expr,
            _ => return None,
        }
    }
    Some(e.clone())
}

struct Rewrite {
    rt: TokenStream,
    error: Option<syn::Error>,
}

impl Rewrite {
    fn fail(&mut self, at: &dyn ToTokens, msg: &str) {
        self.error.get_or_insert_with(|| syn::Error::new_spanned(at, msg));
    }

    /// Wraps an integer that Rust code, not a rewritten operator, will read.
    fn argument(&self, e: &mut Expr) {
        // A literal holds no handle, and neither does what a contract passes by
        // reference: bytes, or a BigintBig.
        if !matches!(e, Expr::Lit(_) | Expr::Reference(_)) {
            let rt = &self.rt;
            *e = parse_quote!(#rt::argument(#e));
        }
    }

    fn call(&mut self, call: &mut syn::ExprCall) {
        let Expr::Path(path) = &*call.func else { return };
        let Some(name) = path.path.segments.last().map(|s| s.ident.to_string()) else { return };
        if path.path.segments[0].ident == "Self" {
            return;
        }
        let raw_first = ["num2bin", "int2str", "int_2_str", "pack"].contains(&name.as_str());
        for (i, arg) in call.args.iter_mut().enumerate() {
            if i == 0 && raw_first {
                let rt = &self.rt;
                *arg = parse_quote!(#rt::num2bin_operand(#arg));
            } else {
                self.argument(arg);
            }
        }
    }

    fn mac(&mut self, mac: &mut syn::Macro) {
        let name = mac.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
        let list = Punctuated::<Expr, Token![,]>::parse_terminated;
        match name.as_str() {
            "assert" | "assert_eq" | "assert_ne" => match list.parse2(mac.tokens.clone()) {
                Ok(mut args) => {
                    // The message shows the source, not the rewritten calls.
                    let source = assertion_text(mac.tokens.clone());
                    if name != "assert" && args.len() >= 2 {
                        let rest: Vec<Expr> = args.iter().skip(2).cloned().collect();
                        let (a, b) = (&args[0], &args[1]);
                        let cmp: Expr = if name == "assert_eq" { parse_quote!(#a == #b) } else { parse_quote!(#a != #b) };
                        args = std::iter::once(cmp).chain(rest).collect();
                        mac.path = parse_quote!(::core::assert);
                    }
                    args.iter_mut().for_each(|e| self.visit_expr_mut(e));
                    if args.len() == 1 {
                        args.push(parse_quote!("assertion failed: {}"));
                        args.push(parse_quote!(#source));
                    }
                    mac.tokens = args.to_token_stream();
                }
                Err(e) => {
                    self.error.get_or_insert(e);
                }
            },
            "vec" => {
                if let Ok(mut args) = list.parse2(mac.tokens.clone()) {
                    args.iter_mut().for_each(|e| self.visit_expr_mut(e));
                    mac.tokens = args.to_token_stream();
                } else {
                    self.fail(mac, "write this vec! as a list of elements in a contract");
                }
            }
            _ => self.fail(mac, "this macro has no Script counterpart, and its operators would be Rust's"),
        }
    }
}

impl VisitMut for Rewrite {
    // Attributes and types hold no contract operator.
    fn visit_attribute_mut(&mut self, _: &mut syn::Attribute) {}
    fn visit_type_mut(&mut self, _: &mut syn::Type) {}

    fn visit_macro_mut(&mut self, m: &mut syn::Macro) {
        self.mac(m);
    }

    fn visit_expr_mut(&mut self, e: &mut Expr) {
        if let Some(mut operand) = tilde_operand(e) {
            self.visit_expr_mut(&mut operand);
            let rt = &self.rt;
            *e = parse_quote!(#rt::invert(#operand));
            return;
        }
        match e {
            Expr::Match(_) | Expr::Let(_) => {
                self.fail(e, "a pattern compares with Rust's ==; use `if` with == in a contract")
            }
            // `-5` is a literal.
            Expr::Unary(u) if matches!((&u.op, &*u.expr), (UnOp::Neg(_), Expr::Lit(_))) => return,
            _ => {}
        }
        visit_mut::visit_expr_mut(self, e);
        let rt = self.rt.clone();
        match e {
            Expr::Unary(u) if matches!(u.op, UnOp::Neg(_)) => {
                let x = &u.expr;
                *e = parse_quote!(#rt::negate(#x));
            }
            Expr::Binary(b) => {
                let (l, r) = (&b.left, &b.right);
                let op = b.op.to_token_stream().to_string();
                *e = match b.op {
                    BinOp::And(_) | BinOp::Or(_) => return,
                    BinOp::Eq(_) => parse_quote!(#rt::equal(&(#l), &(#r))),
                    BinOp::Ne(_) => parse_quote!(!#rt::equal(&(#l), &(#r))),
                    BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_) => {
                        parse_quote!(#rt::compare(#op, &(#l), &(#r)))
                    }
                    BinOp::AddAssign(_) | BinOp::SubAssign(_) | BinOp::MulAssign(_) | BinOp::DivAssign(_)
                    | BinOp::RemAssign(_) | BinOp::BitAndAssign(_) | BinOp::BitOrAssign(_)
                    | BinOp::BitXorAssign(_) | BinOp::ShlAssign(_) | BinOp::ShrAssign(_) => {
                        let op = op.trim_end_matches('=');
                        parse_quote!({ let __runar_rhs = #r; #rt::assign(#op, &mut (#l), __runar_rhs) })
                    }
                    _ => parse_quote!(#rt::binary(#op, #l, #r)),
                };
            }
            Expr::Cast(c) => self.argument(&mut c.expr),
            Expr::Range(r) => {
                for end in [&mut r.start, &mut r.end].into_iter().flatten() {
                    self.argument(end);
                }
            }
            Expr::Call(c) => self.call(c),
            _ => {}
        }
    }
}

/// Splits `pub fn m(&mut self, ..)` into a private body and a wrapper that marks
/// the spend: when the outermost one ends, the state holds plain numbers.
fn wrap_public_methods(imp: &mut syn::ItemImpl, state: &[(syn::Ident, syn::Type)], rt: &TokenStream) -> syn::Result<()> {
    let mut wrappers = Vec::new();
    for item in imp.items.iter_mut() {
        let syn::ImplItem::Fn(f) = item else { continue };
        let by_mut_ref = f.sig.receiver().is_some_and(|r| r.reference.is_some() && r.mutability.is_some());
        if !matches!(f.vis, syn::Visibility::Public(_)) || !by_mut_ref {
            continue;
        }
        let mut outer = f.clone();
        // A `self` spelled here would not be the contract's: macro hygiene.
        let this = f.sig.receiver().map(|r| r.self_token);
        let (mut names, mut integers) = (Vec::new(), Vec::new());
        for arg in outer.sig.inputs.iter_mut() {
            let syn::FnArg::Typed(t) = arg else { continue };
            let syn::Pat::Ident(p) = &mut *t.pat else {
                return Err(syn::Error::new_spanned(&t.pat, "a contract parameter must be a plain name"));
            };
            p.mutability = None;
            let ty = t.ty.to_token_stream().to_string();
            if ["Bigint", "Int", "i64"].contains(&ty.as_str()) {
                integers.push(p.ident.clone());
            }
            names.push(p.ident.clone());
        }
        let body = format_ident!("__runar_{}", f.sig.ident, span = Span::call_site());
        let fields: Vec<_> = state.iter().map(|(name, _)| name).collect();
        outer.block = parse_quote!({
            let __runar_spend = #rt::enter(#this as *const Self as *const ());
            if __runar_spend.outermost {
                #(#rt::refuse_reserved(&mut #this.#fields);)*
                #({ let mut n = #integers; #rt::refuse_reserved(&mut n); })*
            }
            let __runar_result = #this.#body(#(#names),*);
            if __runar_spend.outermost {
                #(#rt::settle(&mut #this.#fields);)*
            }
            __runar_result
        });
        f.sig.ident = body;
        f.vis = syn::Visibility::Inherited;
        f.attrs.clear();
        wrappers.push(syn::ImplItem::Fn(outer));
    }
    imp.items.extend(wrappers);
    Ok(())
}
