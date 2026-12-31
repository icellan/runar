//! F-0062: the Rust typed-wrapper generator (`generate_rust`) mapped every
//! `PubKey` parameter to `SdkValue::Auto`, in the constructor and in method
//! args alike. Two consequences, both reproduced here against wrappers
//! generated from REAL compiler output (`runar_compiler_rust`), written into a
//! throwaway crate, compiled and run with `cargo test`:
//!
//!   1. A contract with a `PubKey` constructor param could not be built: the
//!      generated `new()` passed `Auto`, and `RunarContract::new` panics on a
//!      non-hex constructor arg.
//!   2. A method `PubKey` argument the caller passed was silently dropped:
//!      `prepare_call` resolves an `Auto` PubKey slot to the SIGNER's key, so
//!      `transfer(new_owner = B)` committed the signer as the new owner and
//!      `unlock(pub_key = B)` pushed the signer's key, not B.
//!
//! The fix maps `PubKey` to `SdkValue::Bytes(<arg>)`, as the TypeScript
//! reference generator's `rustSdkValueExpr` does.
//!
//! What this test proves:
//!   - The generated `OwnedContract::new` (PubKey ctor) no longer panics and
//!     splices the caller's key into the locking script.
//!   - The generated stateful `transfer(B)` (signer A) commits B, not A, in the
//!     continuation state the SDK tracks after the call.
//!   - The generated `prepare_unlock(B)` on the real P2PKH artifact (signer A)
//!     pushes `21 || B` in the input-0 unlocking script and never A's key.
//!
//! What this test does not prove:
//!   - Anything on a live node; the P2PKH spend is only prepared, not signed
//!     or broadcast (A cannot sign for B's hash anyway).
//!   - The `https://` / plaintext-credential half of AG-BUG-048
//!     (`rpc_provider.rs`); that is a separate defect.
//!   - The other six SDK generators (they already pass PubKey through).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use runar_lang::sdk::{generate_rust, LocalSigner, RunarArtifact, Signer};

fn repo_root() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.pop();
    p
}

const OWNED_SOURCE: &str = r#"import { StatefulSmartContract, PubKey, Sig, assert, checkSig } from 'runar-lang';
class Owned extends StatefulSmartContract {
  owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public transfer(sig: Sig, newOwner: PubKey): void {
    assert(checkSig(sig, this.owner));
    this.owner = newOwner;
  }
}
"#;

fn compile(src: &str, name: &str) -> (RunarArtifact, String) {
    let a = runar_compiler_rust::compile_from_source_str(src, Some(name)).expect("compile");
    let json = serde_json::to_string(&a).unwrap();
    (serde_json::from_str(&json).unwrap(), json)
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[test]
fn f0062_generated_wrappers_pass_caller_pubkeys_through() {
    let p2pkh_src = include_str!("../../../examples/ts/p2pkh/P2PKH.runar.ts");
    let (p2pkh_art, p2pkh_json) = compile(p2pkh_src, "P2PKH.runar.ts");
    let (owned_art, owned_json) = compile(OWNED_SOURCE, "Owned.runar.ts");

    // Signer A (key 3) and a distinct counterparty B (key 5).
    let key_a = format!("{:064x}", 3);
    let key_b = format!("{:064x}", 5);
    let pub_a = LocalSigner::new(&key_a).unwrap().get_public_key().unwrap();
    let pub_b = LocalSigner::new(&key_b).unwrap().get_public_key().unwrap();
    assert_ne!(pub_a, pub_b);
    let pkh_b = hex_encode(&runar_lang::prelude::hash160(&hex_decode(&pub_b)));

    let root = repo_root().join("packages").join("runar-rs").join("target").join("f0062-codegen-check");
    let crate_dir = root.join("crate");
    let _ = fs::remove_dir_all(&crate_dir);
    fs::create_dir_all(crate_dir.join("src")).unwrap();
    let runar_rs_path = repo_root().join("packages").join("runar-rs");
    fs::write(
        crate_dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"f0062-codegen-check\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\n[dependencies]\nrunar = {{ package = \"runar-lang\", path = {:?} }}\nnum-bigint = \"0.4\"\nserde_json = \"1\"\n",
            runar_rs_path.to_str().unwrap()
        ),
    )
    .unwrap();
    let lock_src = runar_rs_path.join("Cargo.lock");
    if lock_src.exists() {
        let _ = fs::copy(&lock_src, crate_dir.join("Cargo.lock"));
    }
    fs::write(crate_dir.join("p2pkh.json"), &p2pkh_json).unwrap();
    fs::write(crate_dir.join("owned.json"), &owned_json).unwrap();

    let mut files: HashMap<&str, String> = HashMap::new();
    files.insert("p2pkh", generate_rust(&p2pkh_art));
    files.insert("owned", generate_rust(&owned_art));
    files.insert(
        "callsite",
        format!(
            r#"
use runar::sdk::{{LocalSigner, MockProvider, RunarArtifact, RunarContract, SdkValue, Signer, Utxo}};
use runar::sdk::script_utils::build_p2pkh_script;

const KEY_A: &str = "{key_a}";
const PUB_A: &str = "{pub_a}";
const PUB_B: &str = "{pub_b}";
const PKH_B: &str = "{pkh_b}";

fn artifact(name: &str) -> RunarArtifact {{
    let path = format!("{{}}/{{}}", env!("CARGO_MANIFEST_DIR"), name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}}

fn provider_for(signer: &LocalSigner, locking: &str) -> (MockProvider, Utxo) {{
    let address = signer.get_address().unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(&address, Utxo {{
        txid: "bb".repeat(32), output_index: 0, satoshis: 100_000, script: build_p2pkh_script(&address),
    }});
    let cu = Utxo {{ txid: "aa".repeat(32), output_index: 0, satoshis: 5_000, script: locking.to_string() }};
    provider.add_contract_utxo(locking, cu.clone());
    (provider, cu)
}}

/// Half 1 (CL-BUG-216): the PubKey constructor arg reaches the locking script.
#[test]
fn pubkey_constructor_does_not_panic() {{
    use crate::owned::{{OwnedConstructorArgs, OwnedContract}};
    let c = OwnedContract::new(artifact("owned.json"), OwnedConstructorArgs {{ owner: PUB_A.to_string() }});
    // `owner` is mutable state: serialized raw after the OP_RETURN (0x6a). The
    // hidden `_spentOutpointHash`, zero at deploy, follows it.
    assert!(c.get_locking_script().ends_with(&format!("6a{{}}{{}}", PUB_A, "00".repeat(32))), "{{}}", c.get_locking_script());
}}

/// Half 2 (CL-BUG-216): stateful transfer(B) signed by A commits B, not A.
#[test]
fn stateful_transfer_commits_caller_pubkey() {{
    use crate::owned::OwnedContract;
    let signer = LocalSigner::new(KEY_A).unwrap();
    let locking = RunarContract::new(artifact("owned.json"), vec![SdkValue::Bytes(PUB_A.to_string())]).get_locking_script();
    let (mut provider, cu) = provider_for(&signer, &locking);
    let mut c = OwnedContract::from_utxo(artifact("owned.json"), &cu).unwrap();
    assert_eq!(c.owner(), Some(PUB_A.to_string()));
    c.transfer(PUB_B.to_string(), &mut provider, &signer, None).expect("transfer");
    assert_eq!(c.owner(), Some(PUB_B.to_string()), "new owner must be the caller's key, not the signer's");
}}

/// AG-BUG-048 (codegen half): P2PKH unlock(B) signed by A pushes B, never A.
#[test]
fn p2pkh_prepare_unlock_pushes_caller_pubkey() {{
    use crate::p2pkh::{{P2PKHConstructorArgs, P2PKHContract}};
    let signer = LocalSigner::new(KEY_A).unwrap();
    let locking = P2PKHContract::new(artifact("p2pkh.json"), P2PKHConstructorArgs {{ pub_key_hash: PKH_B.to_string() }}).get_locking_script();
    let (mut provider, cu) = provider_for(&signer, &locking);
    let mut c = P2PKHContract::from_utxo(artifact("p2pkh.json"), &cu).unwrap();
    let prepared = c.prepare_unlock(PUB_B.to_string(), &mut provider, &signer, None).expect("prepare_unlock");
    // Input 0 spends the contract outpoint (aa..aa:0). Its unlocking script
    // is `<72-byte placeholder sig> <pubKey>`; the pubKey must be B. (Input 1,
    // the funding P2PKH input, legitimately pushes A.)
    let outpoint = format!("{{}}00000000", "aa".repeat(32));
    let at = prepared.tx_hex.find(&outpoint).expect("contract input") + outpoint.len();
    let len = usize::from_str_radix(&prepared.tx_hex[at..at + 2], 16).unwrap();
    let unlock = &prepared.tx_hex[at + 2..at + 2 + 2 * len];
    assert_eq!(unlock, format!("48{{}}21{{}}", "00".repeat(72), PUB_B), "input-0 unlocking script must push caller key B, not signer key A");
}}
"#
        ),
    );
    let mut lib_rs = String::new();
    for (name, src) in &files {
        lib_rs.push_str(&format!("pub mod {name};\n"));
        fs::write(crate_dir.join("src").join(format!("{name}.rs")), src).unwrap();
    }
    fs::write(crate_dir.join("src").join("lib.rs"), lib_rs).unwrap();

    let output = Command::new(env!("CARGO"))
        .arg("test")
        .arg("--offline")
        .current_dir(&crate_dir)
        .env("CARGO_TARGET_DIR", root.join("target"))
        .output()
        .expect("spawn cargo test");
    assert!(
        output.status.success(),
        "generated-wrapper PubKey tests failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
