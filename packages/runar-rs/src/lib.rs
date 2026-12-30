//! Rúnar smart contract development crate.
//!
//! Provides types, mock crypto functions, and real hash functions for
//! developing and testing Rúnar contracts in Rust. Import the prelude
//! to get everything:
//!
//! ```ignore
//! use runar::prelude::*;
//! ```

pub mod analyzer;
pub mod ec;
pub mod ecdsa;
pub mod p256;
pub mod p384;
pub mod prelude;
pub mod rabin;
#[doc(hidden)]
pub mod script_operators;
pub mod sdk;
pub mod slh_dsa;
pub mod test_keys;
pub mod wots;
pub mod wots_plus;

// Re-export proc-macro attributes so `#[runar::contract]` works.
pub use runar_lang_macros::{contract, sighash, stateful_contract, unsafe_contract};

#[doc(hidden)]
pub use runar_lang_macros::__native_contract;

/// Compiles a `.runar.rs` contract as native Rust whose operators follow the
/// compiled script, for `cargo test`:
///
/// ```ignore
/// runar::native_contract! {
///     #[path = "MyContract.runar.rs"]
///     mod contract;
/// }
/// use contract::*;
/// ```
///
/// Without it `#[runar::contract]` is a compile error: `5 & 256` is 0 on `i64`
/// and aborts on chain.
#[macro_export]
macro_rules! native_contract {
    ($($module:tt)*) => {
        $crate::__native_contract! { ($crate) $($module)* }
    };
}

/// Runs the Rúnar frontend (parse → validate → typecheck) on a `.runar.rs`
/// source string. Returns `Ok(())` if the contract is valid Rúnar, or an
/// error describing what failed.
///
/// ```ignore
/// #[test]
/// fn test_compile() {
///     let source = include_str!("MyContract.runar.rs");
///     runar::compile_check(source, "MyContract.runar.rs").unwrap();
/// }
/// ```
pub fn compile_check(source: &str, file_name: &str) -> Result<(), String> {
    let parse_result = runar_compiler_rust::frontend::parser::parse_source(source, Some(file_name));
    if !parse_result.errors.is_empty() {
        let msgs: Vec<String> = parse_result.errors.iter().map(|e| e.to_string()).collect();
        return Err(format!("parse errors: {}", msgs.join("; ")));
    }

    let contract = parse_result
        .contract
        .ok_or_else(|| format!("no contract found in {}", file_name))?;

    let validation = runar_compiler_rust::frontend::validator::validate(&contract);
    if !validation.errors.is_empty() {
        return Err(format!("validation errors: {}", validation.error_strings().join("; ")));
    }

    // D25: the effective continuation sighash (resolved by validate on a copy).
    let mut contract = contract;
    runar_compiler_rust::frontend::continuation_binding::resolve_continuation_binding(&mut contract);

    let tc = runar_compiler_rust::frontend::typecheck::typecheck(&contract);
    if !tc.errors.is_empty() {
        return Err(format!("type check errors: {}", tc.error_strings().join("; ")));
    }

    // Pass 3b: expand fixed arrays (also runs in compile pipeline).
    let expand =
        runar_compiler_rust::frontend::expand_fixed_arrays::expand_fixed_arrays(
            &runar_compiler_rust::frontend::continuation_binding::inject_continuation_binding(&contract),
        );
    if !expand.errors.is_empty() {
        let msgs: Vec<String> = expand.errors.iter().map(|e| e.format_message()).collect();
        return Err(format!("expand-fixed-arrays errors: {}", msgs.join("; ")));
    }

    Ok(())
}
