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

/// Runs the Rúnar compiler up to ANF lowering (parse → validate → typecheck →
/// expand fixed arrays → ANF) on a `.runar.rs` source string. Returns `Ok(())`
/// if the contract is valid Rúnar, or an error describing what failed. It does
/// not run stack lowering, whose few refusals (a stack deeper than the limit,
/// for example) only a full compile sees.
///
/// ```ignore
/// #[test]
/// fn test_compile() {
///     let source = include_str!("MyContract.runar.rs");
///     runar::compile_check(source, "MyContract.runar.rs").unwrap();
/// }
/// ```
pub fn compile_check(source: &str, file_name: &str) -> Result<(), String> {
    // F-1191: the compiler's own passes 1-4. A list of passes kept here stopped
    // before ANF lowering, so it accepted contracts that pass refuses.
    runar_compiler_rust::compile_source_str_to_ir(source, Some(file_name)).map(|_| ())
}
