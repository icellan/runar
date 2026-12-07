//! F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
//! for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must
//! be `SdkValue::Int` / `BigInt` / `Bool`. `encode_arg` dispatched on the
//! value, not the type, and pushed every `SdkValue::Bytes` as hex, so
//! `Bytes("800001")` for a deadline baked 03 80 00 01 (65664) instead of
//! 03 01 35 0c (800001), and a Rabin modulus passed as `Bytes` became raw
//! bytes.
//!
//! Proves: `RunarContract::new` panics naming the param for `Bytes`, `Auto`,
//! `EmptySig` and a non-FixedArray `Array` on those params (and a `Bytes` leaf
//! of a `FixedArray<bigint, 2>`); `call` refuses `Bytes` / `Auto` numeric
//! method args; native values encode as before (800001 -> 0301350c);
//! `from_utxo` still restores.
//! Does NOT prove: ByteString-family method-arg hex validation (out of scope),
//! bool/int cross-typing (byte-identical, left alone), on-chain execution.

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{
    DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo,
};
use std::panic::{catch_unwind, AssertUnwindSafe};

fn pk() -> String {
    format!("02{}", "11".repeat(32))
}

fn artifact(ty: &str, method_ty: &str) -> RunarArtifact {
    serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0",
        "compilerVersion": "0.1.0",
        "contractName": "Price",
        "abi": {
            "constructor": { "params": [{ "name": "deadline", "type": ty }, { "name": "owner", "type": "PubKey" }] },
            "methods": [{ "name": "unlock", "params": [{ "name": "x", "type": method_ty }], "isPublic": true }]
        },
        "script": "00006d7551",
        "asm": "",
        "buildTimestamp": "2026-03-02T00:00:00.000Z",
        "constructorSlots": [{ "paramIndex": 0, "byteOffset": 0 }, { "paramIndex": 1, "byteOffset": 1 }]
    }))
    .expect("artifact")
}

fn construct(a: RunarArtifact, args: Vec<SdkValue>) -> Result<RunarContract, String> {
    match catch_unwind(AssertUnwindSafe(|| RunarContract::new(a, args))) {
        Ok(c) => Ok(c),
        Err(payload) => match payload.downcast::<String>() {
            Ok(msg) => Err(*msg),
            Err(other) => std::panic::resume_unwind(other),
        },
    }
}

#[test]
fn item_assertion_800001_never_bakes_03800001_f0162() {
    match construct(
        artifact("bigint", "bigint"),
        vec![SdkValue::Bytes("800001".into()), SdkValue::Bytes(pk())],
    ) {
        Ok(c) => {
            let s = c.get_locking_script();
            assert!(!s.contains("03800001"), "baked the wrong deadline: {}", s);
            panic!("want refusal, got {}", s);
        }
        Err(e) => assert!(
            e.contains("constructor arg 'deadline' (bigint) of Price must be an integer"),
            "{}",
            e
        ),
    }
}

#[test]
fn non_native_numeric_ctor_arg_is_refused_f0162() {
    for ty in ["bigint", "RabinPubKey", "RabinSig"] {
        for arg in [
            SdkValue::Bytes("800001".into()),
            SdkValue::Bytes("0c3501".into()),
            SdkValue::Auto,
            SdkValue::EmptySig,
            SdkValue::Array(vec![SdkValue::Int(1)]),
        ] {
            let err = construct(
                artifact(ty, "bigint"),
                vec![arg.clone(), SdkValue::Bytes(pk())],
            )
            .err()
            .unwrap_or_else(|| panic!("{} {:?} must be refused", ty, arg));
            assert!(
                err.contains(&format!(
                    "constructor arg 'deadline' ({}) of Price must be an integer",
                    ty
                )),
                "{}",
                err
            );
        }
    }
    for arg in [SdkValue::Bytes("01".into()), SdkValue::Auto] {
        let err = construct(
            artifact("boolean", "bigint"),
            vec![arg, SdkValue::Bytes(pk())],
        )
        .err()
        .expect("refused");
        assert!(
            err.contains("constructor arg 'deadline' (boolean) of Price must be a boolean"),
            "{}",
            err
        );
    }
}

#[test]
fn fixed_array_bytes_leaf_is_refused_f0162() {
    let a: RunarArtifact = serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0", "compilerVersion": "0.1.0", "contractName": "Fa",
        "abi": {
            "constructor": { "params": [{ "name": "xs", "type": "FixedArray<bigint, 2>",
                "fixedArray": { "elementType": "bigint", "length": 2, "syntheticNames": ["xs__0", "xs__1"] } }] },
            "methods": []
        },
        "script": "00006d51", "asm": "", "buildTimestamp": "2026-03-02T00:00:00.000Z",
        "constructorSlots": [{ "paramIndex": 0, "byteOffset": 0 }]
    }))
    .unwrap();
    let err = construct(
        a.clone(),
        vec![SdkValue::Array(vec![
            SdkValue::Int(1),
            SdkValue::Bytes("02".into()),
        ])],
    )
    .err()
    .expect("refused");
    assert!(
        err.contains("constructor arg 'xs' (FixedArray<bigint, 2>) of Fa must be an integer"),
        "{}",
        err
    );
    construct(
        a,
        vec![SdkValue::Array(vec![SdkValue::Int(1), SdkValue::Int(2)])],
    )
    .expect("native accepted");
}

#[test]
fn native_values_encode_as_before_f0162() {
    let tail = format!("21{}6d7551", pk());
    let c = construct(
        artifact("bigint", "bigint"),
        vec![SdkValue::Int(800001), SdkValue::Bytes(pk())],
    )
    .unwrap();
    assert_eq!(c.get_locking_script(), format!("0301350c{}", tail));
    let c = construct(
        artifact("RabinPubKey", "bigint"),
        vec![
            SdkValue::BigInt(num_bigint::BigInt::from(800001)),
            SdkValue::Bytes(pk()),
        ],
    )
    .unwrap();
    assert_eq!(c.get_locking_script(), format!("0301350c{}", tail));
    let c = construct(
        artifact("boolean", "bigint"),
        vec![SdkValue::Bool(true), SdkValue::Bytes(pk())],
    )
    .unwrap();
    assert_eq!(c.get_locking_script(), format!("51{}", tail));
}

#[test]
fn from_utxo_still_restores_f0162() {
    let c = construct(
        artifact("RabinPubKey", "bigint"),
        vec![SdkValue::Int(800001), SdkValue::Bytes(pk())],
    )
    .unwrap();
    let script = c.get_locking_script();
    let r = RunarContract::from_utxo(
        artifact("RabinPubKey", "bigint"),
        &Utxo {
            txid: "bb".repeat(32),
            output_index: 0,
            satoshis: 1000,
            script: script.clone(),
        },
    )
    .expect("restore");
    assert_eq!(r.get_locking_script(), script);
}

fn deployed(method_ty: &str) -> (RunarContract, MockProvider, LocalSigner) {
    let signer = LocalSigner::new(&format!("{}01", "00".repeat(31))).unwrap();
    let address = signer.get_address().unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(
        &address,
        Utxo {
            txid: "aa".repeat(32),
            output_index: 0,
            satoshis: 100_000,
            script: build_p2pkh_script(&address),
        },
    );
    let mut c = RunarContract::new(
        artifact("bigint", method_ty),
        vec![SdkValue::Int(800001), SdkValue::Bytes(pk())],
    );
    c.deploy(
        &mut provider,
        &signer,
        &DeployOptions {
            satoshis: 50_000,
            change_address: None,
            funding_signer: None,
            acknowledge_unsound: vec![],
        },
    )
    .expect("deploy");
    (c, provider, signer)
}

#[test]
fn non_native_method_arg_is_refused_f0162() {
    for arg in [SdkValue::Bytes("1000".into()), SdkValue::Auto] {
        let (mut c, mut p, s) = deployed("bigint");
        let err = c
            .call("unlock", &[arg.clone()], &mut p, &s, None)
            .err()
            .unwrap_or_else(|| panic!("{:?} must be refused", arg));
        assert!(
            err.contains("method 'unlock' arg 'x' (bigint) must be an integer"),
            "{}",
            err
        );
    }
    let (mut c, mut p, s) = deployed("boolean");
    let err = c
        .call("unlock", &[SdkValue::Bytes("01".into())], &mut p, &s, None)
        .err()
        .expect("refused");
    assert!(
        err.contains("method 'unlock' arg 'x' (boolean) must be a boolean"),
        "{}",
        err
    );
    let (mut c, mut p, s) = deployed("bigint");
    c.call("unlock", &[SdkValue::Int(1000)], &mut p, &s, None)
        .expect("native method arg");
}
