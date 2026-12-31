//! Frontend passes for compiling `.runar.ts` source files.
//!
//! Passes:
//!   1. Parse — SWC TypeScript parser -> Rúnar AST
//!   2. Validate — structural/semantic validation
//!   3. Typecheck — type checking with builtins and subtyping
//!   4. ANF Lower — flatten to ANF IR consumed by the backend

pub mod anf_lower;
pub mod anf_optimize;
mod array_locals;
pub mod constant_fold;
pub mod dce;
pub mod ast;
pub mod diagnostic;
pub mod expand_fixed_arrays;
pub mod identifier_collision;
pub mod input_limits;
pub mod int_literal;
pub mod const_reassign;
pub mod continuation_binding;
pub mod continuation_rules;
pub mod multisig_repeated_key;
pub mod locktime_domain;
pub mod loop_condition;
pub mod constructor_writes;
pub mod loop_var_write;
pub mod parser;
pub mod preimage_checked;
pub mod reserved_names;
pub mod parser_gocontract;
pub mod parser_java;
pub mod parser_move;
pub mod parser_python;
pub mod parser_ruby;
pub mod parser_rustmacro;
pub mod parser_sol;
pub mod parser_zig;
pub mod side_effect_summary;
pub mod sighash_directive;
pub mod binding_variant_directive;
pub mod sighash_validate;
mod tail_return;
pub mod ts_nesting;
pub mod typecheck;
pub mod validator;
