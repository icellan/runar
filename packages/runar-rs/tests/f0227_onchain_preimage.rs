//! F-0227: `execute_on_chain_authoritative` over compiled stateful methods,
//! from the cross-SDK vectors in `conformance/sdk-preimage` (made and validated
//! with `@bsv/sdk` `Spend` by the TypeScript suite).
//!
//! Proves: the preimage of a real terminal spend is accepted, with the state
//! unchanged; one that hashes to the given sighash but carries another state,
//! sighash type, field or script is refused, and so is any preimage without the
//! artifact; a method with a continuation is refused.

use std::collections::HashMap;

use runar_lang::sdk::anf_interpreter::{execute_on_chain_authoritative, ANFProgram, OnChainCryptoContext};
use runar_lang::sdk::{RunarArtifact, SdkValue};
use serde_json::Value;

fn revive(v: &Value) -> SdkValue {
    match v {
        Value::Bool(b) => SdkValue::Bool(*b),
        Value::String(s) => match s.strip_suffix('n').and_then(|d| d.parse::<i64>().ok()) {
            Some(n) => SdkValue::Int(n),
            None => SdkValue::Bytes(s.clone()),
        },
        other => panic!("unexpected value {other}"),
    }
}

fn revive_map(v: &Value) -> HashMap<String, SdkValue> {
    v.as_object().unwrap().iter().map(|(k, x)| (k.clone(), revive(x))).collect()
}

#[test]
fn f0227_onchain_preimage_vectors() {
    let doc: Value = serde_json::from_str(include_str!("../../../conformance/sdk-preimage/vectors.json")).unwrap();
    replay(&doc);
    replay(&doc["stateless"]);
    replay(&doc["asm"]);
}

fn replay(doc: &Value) {
    let artifact: RunarArtifact = serde_json::from_value(doc["artifact"].clone()).unwrap();
    let anf: ANFProgram = serde_json::from_value(doc["anf"].clone()).unwrap();
    let ctor_args: Vec<SdkValue> = doc["constructorArgs"].as_array().unwrap().iter().map(revive).collect();
    let cases = doc["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for case in cases {
        let name = format!("{}: {}", case["method"].as_str().unwrap(), case["name"].as_str().unwrap());
        let state = revive_map(&case["state"]);
        let ctx = OnChainCryptoContext::from_hex(case["sighash"].as_str().unwrap()).unwrap();
        let mut artifact = artifact.clone();
        if let Some(params) = case.get("scriptCodeParams") {
            artifact.script_code_params = Some(serde_json::from_value(params.clone()).unwrap());
        }
        let run = |ctx: &OnChainCryptoContext| {
            let args = revive_map(&case["args"]);
            execute_on_chain_authoritative(&anf, case["method"].as_str().unwrap(), &state, &args, &ctor_args, ctx)
        };
        let got = run(&ctx.clone().with_artifact(artifact.clone()));
        let want = match case["refused"].as_str() {
            None => {
                match got {
                    Err(e) => failures.push(format!("{name}: refused: {e}")),
                    Ok((after, _, _)) if after != state => failures.push(format!("{name}: state changed")),
                    Ok(_) => {}
                }
                match run(&ctx) {
                    Err(e) if e.to_string().contains("the artifact is needed") => {}
                    other => failures.push(format!("{name}: {other:?} without the artifact")),
                }
                continue;
            }
            // An opcode abort is an AssertionFailureError in this SDK, too.
            Some("assert" | "abort") => "assert failed",
            Some("state") => "does not carry the state",
            Some("continuation") => "cannot be rebuilt off-chain",
            Some("script") => "is not the script of this contract",
            Some("build") => "script cannot be built",
            Some("argument") => "is not a SigHashPreimage argument of the method",
            Some("recompile") => "compile the contract again with a current compiler",
            Some("digest") => "covers another digest than the supplied sighash",
            Some("version") => "needs a transaction with nVersion greater than 1",
            Some("asm") => "asm() span of the method cannot be checked off-chain",
            Some(other) => panic!("unknown verdict {other}"),
        };
        match got {
            Ok(_) => failures.push(format!("{name}: accepted")),
            Err(e) if !e.to_string().contains(want) => failures.push(format!("{name}: {e}, want {want:?}")),
            Err(_) => {}
        }
    }
    assert!(failures.is_empty(), "{} of {}:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
