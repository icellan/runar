//! The Rust port of the SDK's WOTS+ hybrid wallet helper
//! (`packages/runar-sdk/src/wots-plus-wallet.ts`), graded against:
//! - the cross-SDK fixture `conformance/sdk-wots-plus-wallet/fixture.json`,
//!   which every SDK must reproduce byte for byte;
//! - the RFC 8391 reference implementation's xmss-leaf-7 vector;
//! - spends through `MockProvider`, which executes every known input with
//!   bsv-sdk's `Spend`, so "accepted" means the compiled verifyWOTSPlus script
//!   ran and returned true.
//!
//! Also `finalize_call_with_late_args`, the late-argument hook the helper uses.

use std::collections::HashMap;

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{
    spend_wots_plus_wallet, wots_plus_wallet_contract, wots_plus_wallet_key, DeployOptions,
    LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo, WotsPlusWalletKey,
};
use sha2::{Digest, Sha256};

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}
fn sha256_hex(hex: &str) -> String {
    to_hex(&Sha256::digest(hex_bytes(hex)))
}

fn repo_file(rel: &str) -> String {
    let p = format!("{}/../../{}", env!("CARGO_MANIFEST_DIR"), rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {}", p, e))
}

#[test]
fn cross_sdk_fixture_reproduces_byte_for_byte() {
    let fx: serde_json::Value = serde_json::from_str(&repo_file("conformance/sdk-wots-plus-wallet/fixture.json")).unwrap();
    let cases = fx["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4, "expected 4 fixture cases");
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let input = &c["input"];
        let want = &c["expected"];
        let s = |v: &serde_json::Value| v.as_str().unwrap().to_string();
        let key = wots_plus_wallet_key(
            &s(&input["skSeed"]),
            &s(&input["pubSeed"]),
            input["index"].as_u64().unwrap() as u32,
            input["layer"].as_u64().unwrap() as u32,
            s(&input["tree"]).parse::<u64>().unwrap(),
        )
        .unwrap_or_else(|e| panic!("{}: key: {}", name, e));
        assert_eq!(key.ots_address, s(&want["otsAddress"]), "{}: otsAddress", name);
        assert_eq!(key.ltree_address, s(&want["ltreeAddress"]), "{}: ltreeAddress", name);
        assert_eq!(key.public_key, s(&want["publicKey"]), "{}: publicKey", name);
        assert_eq!(key.public_key_hash, s(&want["publicKeyHash"]), "{}: publicKeyHash", name);

        let contract = wots_plus_wallet_contract(&s(&input["ecdsaPubKeyHash"]), &key).unwrap();
        assert_eq!(sha256_hex(&contract.get_locking_script()), s(&want["lockingScriptSha256"]), "{}: lockingScriptSha256", name);

        let ecdsa_sig = s(&input["ecdsaSig"]);
        assert_eq!(sha256_hex(&ecdsa_sig), s(&want["digest"]), "{}: digest", name);
        let wots_sig = key.sign(&s(&want["digest"])).unwrap();
        assert_eq!(wots_sig, s(&want["wotsSig"]), "{}: wotsSig", name);

        let unlock = contract
            .build_unlocking_script(
                "spend",
                &[
                    SdkValue::Bytes(wots_sig),
                    SdkValue::Bytes(key.public_key.clone()),
                    SdkValue::Bytes(ecdsa_sig),
                    SdkValue::Bytes(s(&input["ecdsaPubKey"])),
                ],
            )
            .unwrap();
        assert_eq!(unlock, s(&want["unlockingScript"]), "{}: unlockingScript", name);
    }
}

#[test]
fn derives_the_reference_xmss_leaf_7_key() {
    let vs: serde_json::Value = serde_json::from_str(&repo_file("tests/vectors/wots-rfc8391/xmss-reference-vectors.json")).unwrap();
    let v = vs
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"].as_str().unwrap().starts_with("xmss-leaf-7"))
        .expect("xmss-leaf-7 vector");
    let s = |k: &str| v[k].as_str().unwrap().to_string();
    let key = wots_plus_wallet_key(&s("skSeed"), &s("pubSeed"), 7, 0, 0).unwrap();
    let want = format!("{}{}{}{}", s("pubSeed"), &s("otsAddr")[..40], &s("ltreeAddr")[..40], s("leaf"));
    assert_eq!(key.public_key, want);
    assert_eq!(key.public_key_hash, sha256_hex(&want));
}

#[test]
fn rejects_invalid_params() {
    let sk = "42".repeat(32);
    let ps = "13".repeat(32);
    let e = wots_plus_wallet_key(&sk[2..], &ps, 0, 0, 0).unwrap_err();
    assert!(e.contains("32 bytes"), "{}", e);
    let e = wots_plus_wallet_key(&sk, &format!("zz{}", &ps[2..]), 0, 0, 0).unwrap_err();
    assert!(e.contains("32 bytes"), "{}", e);
    let key = wots_plus_wallet_key(&sk, &ps, 0, 0, 0).unwrap();
    let e = wots_plus_wallet_contract(&"00".repeat(19), &key).expect_err("19-byte hash must be refused");
    assert!(e.contains("20 bytes"), "{}", e);
}

// --- spends through the validating MockProvider -----------------------------

const SIGNER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000009";

fn deploy_opts(satoshis: i64) -> DeployOptions {
    DeployOptions { satoshis, change_address: None, funding_signer: None, acknowledge_unsound: vec![] }
}

/// Deploys a wallet output for leaf `index` committing to `signer`'s key, on a
/// validating MockProvider.
fn deployed(index: u32, signer: &dyn Signer) -> (RunarContract, WotsPlusWalletKey, MockProvider) {
    let address = signer.get_address().unwrap();
    let pub_key = signer.get_public_key().unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(
        &address,
        Utxo { txid: "22".repeat(32), output_index: 0, satoshis: 1_000_000, script: build_p2pkh_script(&address) },
    );
    let key = wots_plus_wallet_key(&"42".repeat(32), &"13".repeat(32), index, 0, 0).unwrap();
    let pkh = to_hex(&runar_lang::prelude::hash160(&hex_bytes(&pub_key)));
    let mut contract = wots_plus_wallet_contract(&pkh, &key).unwrap();
    contract.deploy(&mut provider, signer, &deploy_opts(50_000)).expect("deploy");
    (contract, key, provider)
}

/// Signs with a fixed sighash type whatever it is asked for.
struct Scoped(LocalSigner, u32);
impl Signer for Scoped {
    fn get_public_key(&self) -> Result<String, String> {
        self.0.get_public_key()
    }
    fn get_address(&self) -> Result<String, String> {
        self.0.get_address()
    }
    fn sign(&self, tx: &str, i: usize, sub: &str, sats: i64, _ty: Option<u32>) -> Result<String, String> {
        self.0.sign(tx, i, sub, sats, Some(self.1))
    }
}

#[test]
fn spend_is_accepted_by_the_compiled_verifier() {
    let signer = LocalSigner::new(SIGNER_KEY).unwrap();
    let (mut contract, key, mut provider) = deployed(3, &signer);
    let (txid, _) = spend_wots_plus_wallet(&mut contract, &key, &signer, &mut provider, None).expect("spend");
    assert_eq!(txid.len(), 64);
    let r = provider.last_validation_report();
    assert!(r.validated > 0 && r.validated == r.total, "not every input executed: {:?}", r);
}

#[test]
fn a_key_the_output_does_not_commit_to_is_rejected_by_the_script() {
    let signer = LocalSigner::new(SIGNER_KEY).unwrap();
    let (mut contract, _, mut provider) = deployed(3, &signer);
    let other = wots_plus_wallet_key(&"42".repeat(32), &"13".repeat(32), 4, 0, 0).unwrap();
    let e = spend_wots_plus_wallet(&mut contract, &other, &signer, &mut provider, None).expect_err("must be rejected");
    assert!(e.contains("input 0") && e.contains("REJECTED"), "want a script rejection of input 0, got: {}", e);
}

#[test]
fn refuses_a_non_all_forkid_signature_before_broadcasting() {
    let wrong = Scoped(LocalSigner::new(SIGNER_KEY).unwrap(), 0xc3);
    let (mut contract, key, mut provider) = deployed(5, &wrong);
    let e = spend_wots_plus_wallet(&mut contract, &key, &wrong, &mut provider, None).expect_err("must be refused");
    assert!(e.contains("SIGHASH_ALL|FORKID"), "{}", e);
}

// --- finalize_call_with_late_args ---------------------------------------------

const LATE_SRC: &str = r#"
  class LateArg extends SmartContract {
    readonly commit: Sha256;
    constructor(commit: Sha256) {
      super(commit);
      this.commit = commit;
    }
    public spend(data: ByteString, sig: Sig, pubKey: PubKey, n: bigint): void {
      assert(sha256(data) == this.commit);
      assert(checkSig(sig, pubKey));
      assert(n == 5n);
    }
  }
"#;

fn late_artifact() -> RunarArtifact {
    let art = runar_compiler_rust::compile_from_source_str(LATE_SRC, Some("LateArg.runar.ts")).expect("compile LateArg");
    serde_json::from_str(&serde_json::to_string(&art).unwrap()).unwrap()
}

fn late_data() -> String {
    "ab".repeat(40)
}

struct LateSetup {
    contract: RunarContract,
    prepared: runar_lang::sdk::PreparedCall,
    sig: String,
    provider: MockProvider,
}

fn late_setup(art: &RunarArtifact) -> LateSetup {
    let signer = LocalSigner::new("0000000000000000000000000000000000000000000000000000000000000007").unwrap();
    let address = signer.get_address().unwrap();
    let pub_key = signer.get_public_key().unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(
        &address,
        Utxo { txid: "11".repeat(32), output_index: 0, satoshis: 500_000, script: build_p2pkh_script(&address) },
    );
    let mut contract = RunarContract::new(art.clone(), vec![SdkValue::Bytes(sha256_hex(&late_data()))]);
    contract.deploy(&mut provider, &signer, &deploy_opts(10_000)).expect("deploy");
    let prepared = contract
        .prepare_call(
            "spend",
            &[SdkValue::Bytes("00".repeat(40)), SdkValue::Auto, SdkValue::Bytes(pub_key), SdkValue::Int(5)],
            &mut provider,
            &signer,
            None,
        )
        .expect("prepare_call");
    let utxo = contract.get_utxo().cloned().unwrap();
    let sig = signer.sign(&prepared.tx_hex, 0, &utxo.script, utxo.satoshis, None).unwrap();
    LateSetup { contract, prepared, sig, provider }
}

fn sigs(s: &LateSetup) -> HashMap<usize, String> {
    HashMap::from([(1usize, s.sig.clone())])
}

#[test]
fn late_args_without_the_late_value_the_placeholder_is_rejected_by_the_script() {
    let art = late_artifact();
    let mut s = late_setup(&art);
    let sg = sigs(&s);
    assert!(s.contract.finalize_call(&s.prepared, &sg, &mut s.provider).is_err());
}

#[test]
fn late_args_a_same_length_value_replaces_the_placeholder_and_is_accepted() {
    let art = late_artifact();
    let mut s = late_setup(&art);
    let sg = sigs(&s);
    let late = HashMap::from([(0usize, late_data())]);
    let (txid, tx) = s.contract.finalize_call_with_late_args(&s.prepared, &sg, &late, &mut s.provider).expect("finalize");
    assert_eq!(txid.len(), 64);
    assert!(tx.raw.unwrap_or_default().contains(&late_data()), "late value missing from the broadcast tx");
    let r = s.provider.last_validation_report();
    assert!(r.validated > 0 && r.validated == r.total, "validated {} of {}", r.validated, r.total);
}

#[test]
fn late_args_refusals_happen_before_anything_is_consumed() {
    let art = late_artifact();
    let cases: Vec<(&str, HashMap<usize, String>, &str)> = vec![
        ("different length", HashMap::from([(0, late_data() + "ab")]), "same byte length"),
        ("Sig slot", HashMap::from([(1, "00".repeat(72))]), "Sig"),
        ("non-byte-string param", HashMap::from([(3, "05".to_string())]), "bigint"),
        ("index out of range", HashMap::from([(9, late_data())]), "no argument"),
        ("not hex", HashMap::from([(0, "zz".repeat(40))]), "hex"),
    ];
    for (name, late, want) in cases {
        let mut s = late_setup(&art);
        let sg = sigs(&s);
        let before = s.provider.last_validation_report().total;
        let e = s
            .contract
            .finalize_call_with_late_args(&s.prepared, &sg, &late, &mut s.provider)
            .err()
            .unwrap_or_else(|| panic!("{}: was accepted", name));
        assert!(e.contains(want), "{}: want an error mentioning {:?}, got {}", name, want, e);
        assert_eq!(s.provider.last_validation_report().total, before, "{}: reached broadcast", name);
        // Nothing was consumed: the same PreparedCall finalizes correctly.
        let good = HashMap::from([(0usize, late_data())]);
        s.contract
            .finalize_call_with_late_args(&s.prepared, &sg, &good, &mut s.provider)
            .unwrap_or_else(|e| panic!("{}: retry after refusal failed: {}", name, e));
    }
}
