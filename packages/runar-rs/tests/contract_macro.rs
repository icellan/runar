//! Integration tests for the Rúnar proc-macro crate.
//!
//! Verifies that `#[contract]` behaves as documented — specifically, that it
//! strips `#[readonly]` field annotations so the struct compiles under rustc.
//! Methods live in a plain `impl` block with no attribute; `pub fn` marks a
//! public spending entry point. The attributes work inside `native_contract!`
//! only (F-0199).

runar_lang::native_contract! {
    mod c1 {
        #[contract]
        pub struct StripsReadonly {
            #[readonly]
            pub a: i64,
            pub b: Vec<u8>,
        }

        impl StripsReadonly {
            pub fn plain(&self) -> i64 {
                self.a
            }

            pub fn with_args(&self, x: i64) -> i64 {
                self.a + x
            }
        }
    }
}
use c1::*;

#[test]
fn strips_readonly_and_preserves_fields() {
    let c = StripsReadonly { a: 7, b: vec![1, 2, 3] };
    assert_eq!(c.a, 7);
    assert_eq!(c.b, vec![1_u8, 2, 3]);
}

#[test]
fn plain_impl_methods_work() {
    let c = StripsReadonly { a: 11, b: vec![] };
    assert_eq!(c.plain(), 11);
    assert_eq!(c.with_args(4), 15);
}

// --- `#[readonly]` with surrounding whitespace is also stripped --------------

runar_lang::native_contract! {
    mod c2 {
        #[contract]
        pub struct StripsSpacedReadonly {
            # [readonly]
            pub a: i64,
        }
    }
}
use c2::*;

#[test]
fn strips_spaced_readonly_form() {
    let c = StripsSpacedReadonly { a: 99 };
    assert_eq!(c.a, 99);
}

// Native `#[path = "...runar.rs"]` tests compile the contract as Rust. The
// Rúnar compiler materialises `self.add_output` / `add_raw_output` /
// `add_data_output` into Bitcoin Script, but rustc needs those methods on
// the struct. The attribute is the output-recording surface — not a free
// function the contract author has to stub in every test file.
runar_lang::native_contract! {
    mod c3 {
        #[contract]
        pub struct RecordsOutputs {
            #[readonly]
            pub owner: Vec<u8>,
            pub count: i64,
        }

        impl RecordsOutputs {
            pub fn bump(&mut self) {
                self.count += 1;
                self.add_output(0, self.count);
                self.add_raw_output(1000, vec![0x51_u8]);
                self.add_data_output(0, vec![1_u8, 2, 3]);
            }
        }
    }
}
use c3::*;

#[test]
fn add_output_intrinsics_exist_on_the_generated_struct() {
    let mut c = RecordsOutputs {
        owner: vec![1, 2, 3],
        count: 0,
    };
    c.bump();
    assert_eq!(c.count, 1);
}

// F-057: `add_output` must RECORD its arguments. It used to discard them, so a
// `#[path]` test could not see what a contract's outputs carried — and token-ft
// / token-nft tested a hand-copied contract instead of the real one. Proves the
// recorded satoshis and mutable fields round-trip in call order and that
// `take_outputs` drains; does not prove anything about emitted Bitcoin Script.
#[test]
fn add_output_records_satoshis_and_mutable_fields() {
    let mut c = RecordsOutputs { owner: vec![1], count: 4 };
    c.bump();
    c.bump();
    let got = RecordsOutputs::take_outputs();
    assert_eq!(
        got,
        vec![
            RecordsOutputsOutput { satoshis: 0, count: 5 },
            RecordsOutputsOutput { satoshis: 0, count: 6 },
        ]
    );
    assert!(RecordsOutputs::take_outputs().is_empty(), "take_outputs drains the log");
}

// N-122: `add_raw_output` / `add_data_output` used to discard their arguments
// entirely — the generated methods existed (so `#[path]` tests compiled) but
// a test could assert nothing about what a contract actually emitted. This
// pins that they now RECORD, the same way F-057 made `add_output` record:
// one typed struct + thread-local log + `take_*` drain per intrinsic. Does
// not prove anything about emitted Bitcoin Script.
#[test]
fn add_raw_output_and_add_data_output_record_their_arguments() {
    let mut c = RecordsOutputs { owner: vec![1], count: 0 };
    c.bump();
    c.bump();

    let raw = RecordsOutputs::take_raw_outputs();
    assert_eq!(
        raw,
        vec![
            RecordsOutputsRawOutput { satoshis: 1000, script: vec![0x51] },
            RecordsOutputsRawOutput { satoshis: 1000, script: vec![0x51] },
        ]
    );
    assert!(RecordsOutputs::take_raw_outputs().is_empty(), "take_raw_outputs drains the log");

    let data = RecordsOutputs::take_data_outputs();
    assert_eq!(
        data,
        vec![
            RecordsOutputsDataOutput { satoshis: 0, data: vec![1, 2, 3] },
            RecordsOutputsDataOutput { satoshis: 0, data: vec![1, 2, 3] },
        ]
    );
    assert!(RecordsOutputs::take_data_outputs().is_empty(), "take_data_outputs drains the log");
}

// The compiler injects `tx_preimage` for checkPreimage. Native Rust still
// declares it on the struct, but it is not a mutable state slot — parsers
// omit it, and `add_output` must too, or token-ft's
// `add_output(sats, owner, balance, merge_balance)` fails to typecheck.
runar_lang::native_contract! {
    mod c4 {
        #[stateful_contract]
        pub struct ImplicitPreimage {
            pub owner: Vec<u8>,
            pub balance: i64,
            pub tx_preimage: Vec<u8>,
            pub tx_preimage_backup: Vec<u8>,
        }

        impl ImplicitPreimage {
            pub fn bump(&mut self) {
                self.add_output(0, self.owner.clone(), self.balance, self.tx_preimage_backup.clone());
            }
        }
    }
}
use c4::*;

#[test]
fn add_output_omits_implicit_preimage() {
    let mut c = ImplicitPreimage {
        owner: vec![1],
        balance: 7,
        tx_preimage: vec![],
        tx_preimage_backup: vec![0xbb],
    };
    c.bump();
    assert_eq!(c.balance, 7);
    assert_eq!(c.tx_preimage_backup, vec![0xbb]);
}

// N-093: `#[embed_always]` (the native spelling of `@embedAlways`) is stripped
// like `#[readonly]`, in either order, and does NOT make a field readonly: a
// field with only `#[embed_always]` stays a mutable state slot, so
// `add_output` takes it positionally. `#[sighash(...)]` (the native spelling
// of `@sighash`) is a pass-through on a plain `impl` method. Proves the
// annotated contract compiles and behaves as plain Rust; does not prove
// anything about the Rúnar frontend's reading of the flags (the compiler's
// n093_native_directives test does that).
runar_lang::native_contract! {
    mod c5 {
        use super::*;

        #[stateful_contract]
        pub struct StripsEmbedAlways {
            #[readonly]
            #[embed_always]
            pub tag: Vec<u8>,
            #[embed_always]
            #[readonly]
            pub other_tag: Vec<u8>,
            #[embed_always]
            pub count: i64,
        }

        impl StripsEmbedAlways {
            #[sighash(SINGLE | FORKID)]
            pub fn bump(&mut self) {
                self.count += 1;
                self.add_output(0, self.count);
            }

            #[runar_lang::sighash(ALL | ANYONECANPAY | FORKID)]
            pub fn tag_len(&self) -> i64 {
                self.tag.len() as i64 + self.other_tag.len() as i64
            }
        }
    }
}
use c5::*;

use runar_lang::sighash;

#[test]
fn n093_embed_always_stripped_and_sighash_passes_through() {
    let mut c = StripsEmbedAlways { tag: vec![1, 2], other_tag: vec![3], count: 0 };
    c.bump();
    assert_eq!(c.count, 1);
    assert_eq!(c.tag_len(), 3);
    assert_eq!(
        StripsEmbedAlways::take_outputs(),
        vec![StripsEmbedAlwaysOutput { satoshis: 0, count: 1 }]
    );
}
