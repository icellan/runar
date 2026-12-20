//! F-1179 (CL-DOC-156) — the README Quick Start.
//!
//! The README's end-to-end example wrote
//! `&DeployOptions { satoshis: 5_000, change_address: None }`, which is missing
//! two fields (E0063), and deployed with `MockSigner`, whose placeholder
//! signature the default validating `MockProvider::testnet()` rejects when it
//! executes the P2PKH funding input. It also said `MockProvider` "does not
//! exercise the on-chain VM", and showed `version = "0.4"` and an MSRV of
//! 1.70 for a 1.0.0-rc.1 crate that depends on `runar-compiler-rust`
//! (`rust-version = "1.87"`).
//!
//! What this proves:
//!   * `quick_start` below, which is the code between the README-BEGIN and
//!     README-END markers, compiles and runs to `count = 2` against
//!     `MockProvider::testnet()` (default validation ON) with a `LocalSigner`;
//!   * every statement of that region appears, trimmed, in the README's Quick
//!     Start code block, so the README cannot drift from compiling code;
//!   * the README no longer shows `MockSigner` / `change_address: None }` in
//!     the Quick Start, the stale `0.4` dependency line or the `1.70` MSRV, and
//!     no longer says the provider "does not exercise the on-chain VM".
//! What it does not prove: the artifact-loading lines (step 1 reads a file in
//! the README; here the artifact is compiled from source) or that the
//! stateful covenant input is run by a script VM (it is counted unvalidatable,
//! see README "How fund-path tests fail closed in the Rust tier").

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo};

const COUNTER: &str = "../../examples/ts/stateful-counter/Counter.runar.ts";

fn counter_artifact() -> RunarArtifact {
    let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(COUNTER)).unwrap();
    let a = runar_compiler_rust::compile_from_source_str(&src, Some("Counter.runar.ts")).expect("compile");
    serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap()
}

fn quick_start(artifact: RunarArtifact) -> Result<i64, String> {
    // README-BEGIN
    // 2. Construct the contract with `count = 0`.
    let mut contract = RunarContract::new(artifact, vec![SdkValue::Int(0)]);

    // 3. Wire up provider + signer. `MockProvider` validates every broadcast by
    //    executing the inputs it knows, so the funding UTXO must pay to the
    //    signer's real key: use a `LocalSigner`, not a `MockSigner`.
    let mut provider = MockProvider::testnet();
    let signer = LocalSigner::new("0000000000000000000000000000000000000000000000000000000000000007")?;
    let address = signer.get_address()?;
    provider.add_utxo(&address, Utxo {
        txid: "aa".repeat(32),
        output_index: 0,
        satoshis: 50_000,
        script: build_p2pkh_script(&address),
    });

    // 4. Deploy.
    let (deploy_txid, _tx) = contract.deploy(
        &mut provider,
        &signer,
        &DeployOptions { satoshis: 5_000, ..Default::default() },
    )?;
    println!("deployed at {}", deploy_txid);

    // 5. Call increment twice (0 -> 1 -> 2). State is tracked automatically.
    contract.call("increment", &[], &mut provider, &signer, None)?;
    contract.call("increment", &[], &mut provider, &signer, None)?;

    // 6. Read state.
    let count = contract.state().get("count").unwrap().as_int();
    assert_eq!(count, 2);
    println!("count = {}", count);
    // README-END
    Ok(count)
}

#[test]
fn quick_start_runs_to_count_2_against_the_default_validating_mock_provider() {
    assert_eq!(quick_start(counter_artifact()).expect("quick start"), 2);
}

fn readme() -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md")).unwrap()
}

/// The README's "End-to-end deploy + call against a `MockProvider`" code block.
fn readme_quick_start_block(text: &str) -> &str {
    let at = text.find("End-to-end deploy + call against a `MockProvider`").expect("quick start heading");
    let open = text[at..].find("```rust\n").expect("code block") + at + "```rust\n".len();
    let close = text[open..].find("\n```").expect("block end") + open;
    &text[open..close]
}

#[test]
fn readme_quick_start_contains_every_statement_the_test_runs() {
    let me = include_str!("f1179_readme_quick_start.rs");
    let begin = me.find("// README-BEGIN\n").unwrap() + "// README-BEGIN\n".len();
    let end = me.find("    // README-END").unwrap();
    let region = &me[begin..end];
    let text = readme();
    let block = readme_quick_start_block(&text);
    let mut checked = 0;
    for line in region.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("//")) {
        assert!(block.contains(line), "README Quick Start is missing this line of the compiled example:\n  {line}");
        checked += 1;
    }
    assert!(checked > 15, "the region check ran over only {checked} lines");
}

#[test]
fn readme_no_longer_carries_the_stale_quick_start_claims() {
    let text = readme();
    let block = readme_quick_start_block(&text);
    assert!(!block.contains("MockSigner::new()"), "Quick Start still deploys with MockSigner");
    assert!(!text.contains("change_address: None }"), "README still has an incomplete DeployOptions literal (E0063)");
    assert!(
        !text.contains("script: format!(\"76a914{}88ac\", \"00\".repeat(20))"),
        "README still funds a UTXO the signer's key cannot spend"
    );
    assert!(!text.contains("does not exercise the on-chain VM"));
    assert!(!text.contains("version = \"0.4\""));
    assert!(!text.contains("Minimum supported Rust version: **1.70**"));
}
