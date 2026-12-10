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

// --- finalize_call_with_late_args on a STATEFUL call ---------------------------
//
// Finalize assembles the stateful unlocking script on its own path (stateful
// prefix, OP_PUSH_TX preimage, method selector), so the late value has to reach
// that path too. Mirrors the TS describe block "finalizeCall late arguments on
// a stateful call".
//
// LIMITATION: unlike the stateless tests above, these cannot be graded by
// script execution. The Rust MockProvider's bsv-sdk Spend refuses OP_2MUL
// (pre-Chronicle policy), which every OP_PUSH_TX covenant emits, so the
// contract input is counted `unvalidatable` and nothing here can REJECT the
// zero placeholder (see `validate_broadcast_tx` in src/sdk/provider.rs and
// docs/audit/upstream-bsv-sdk-op2mul-chronicle.md). The tests pin that bucket,
// then prove structurally: without the late value the placeholder is what is
// broadcast; with it, the value sits in the data slot of the stateful
// unlocking script and the state advances. Execution of the same contract and
// flow is proven by the TS, Go and Python tiers.

const LATE_STATE_SRC: &str = r#"
  class LateState extends StatefulSmartContract {
    readonly commit: Sha256;
    readonly owner: PubKey;
    count: bigint;
    constructor(commit: Sha256, owner: PubKey, count: bigint) {
      super(commit, owner, count);
      this.commit = commit;
      this.owner = owner;
      this.count = count;
    }
    public bump(data: ByteString, sig: Sig): void {
      assert(sha256(data) == this.commit);
      assert(checkSig(sig, this.owner));
      this.count = this.count + 1n;
    }
  }
"#;

const LATE_STATE_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000007";

fn late_state_artifact() -> RunarArtifact {
    let art = runar_compiler_rust::compile_from_source_str(LATE_STATE_SRC, Some("LateState.runar.ts"))
        .expect("compile LateState");
    serde_json::from_str(&serde_json::to_string(&art).unwrap()).unwrap()
}

/// Deploys LateState(count 0), prepares `bump` with a zero placeholder for
/// `data`, and signs input 0 by ECDSA-signing `PreparedCall.sighash`
/// (hash256 of the ALL|FORKID preimage over the OP_CODESEPARATOR-trimmed
/// subscript) — the documented external-signer path.
fn late_state_setup(art: &RunarArtifact) -> LateSetup {
    use k256::ecdsa::signature::hazmat::PrehashSigner;
    use k256::ecdsa::{Signature, SigningKey};

    let signer = LocalSigner::new(LATE_STATE_KEY).unwrap();
    let address = signer.get_address().unwrap();
    let pub_key = signer.get_public_key().unwrap();
    let mut provider = MockProvider::testnet();
    provider.add_utxo(
        &address,
        Utxo { txid: "33".repeat(32), output_index: 0, satoshis: 500_000, script: build_p2pkh_script(&address) },
    );
    let mut contract = RunarContract::new(
        art.clone(),
        vec![SdkValue::Bytes(sha256_hex(&late_data())), SdkValue::Bytes(pub_key), SdkValue::Int(0)],
    );
    contract.deploy(&mut provider, &signer, &deploy_opts(10_000)).expect("deploy");
    let prepared = contract
        .prepare_call("bump", &[SdkValue::Bytes("00".repeat(40)), SdkValue::Auto], &mut provider, &signer, None)
        .expect("prepare_call");
    assert_eq!(prepared.sig_indices, vec![1], "sig_indices");
    let digest = hex_bytes(&prepared.sighash);
    assert_eq!(digest.len(), 32, "prepared.sighash must be a 32-byte digest");
    let key = SigningKey::from_slice(&hex_bytes(LATE_STATE_KEY)).unwrap();
    let (raw, _): (Signature, _) = key.sign_prehash(&digest).expect("sign_prehash");
    let mut der = raw.normalize_s().to_der().as_bytes().to_vec();
    der.push(0x41); // ALL | FORKID
    LateSetup { contract, prepared, sig: to_hex(&der), provider }
}

fn late_state_count(c: &RunarContract) -> SdkValue {
    c.state().get("count").cloned().expect("count in state")
}

/// The broadcast call's report: the P2PKH funding input really executed, the
/// covenant input is the one bsv-sdk cannot run (OP_2MUL).
fn assert_covenant_unvalidatable(p: &MockProvider) {
    let r = p.last_validation_report();
    assert_eq!(r.total, 2, "{r:?}");
    assert_eq!(r.validated, 1, "the P2PKH funding input must really execute: {r:?}");
    assert_eq!(r.unvalidatable, 1, "the covenant input is the one bsv-sdk cannot run (OP_2MUL): {r:?}");
}

/// push(data_hex) push(sig) occurs exactly once in the broadcast tx, before the
/// OP_PUSH_TX preimage push: the value is in the stateful data slot.
fn assert_stateful_arg_slot(s: &LateSetup, data_hex: &str) {
    use runar_lang::sdk::state::encode_push_data;
    let tx = s.provider.get_broadcasted_txs().last().cloned().expect("a broadcast");
    let args = format!("{}{}", encode_push_data(data_hex), encode_push_data(&s.sig));
    assert_eq!(tx.matches(&args).count(), 1, "push(data) push(sig) not found exactly once");
    let pre_at = tx.find(&encode_push_data(&s.prepared.preimage)).expect("preimage push");
    assert!(tx.find(&args).unwrap() < pre_at, "args must precede the preimage push");
}

#[test]
fn late_args_stateful_without_the_late_value_the_placeholder_is_broadcast() {
    let art = late_state_artifact();
    let mut s = late_state_setup(&art);
    let sg = sigs(&s);
    s.contract.finalize_call(&s.prepared, &sg, &mut s.provider).expect("finalize");
    assert_covenant_unvalidatable(&s.provider);
    assert_stateful_arg_slot(&s, &"00".repeat(40));
    assert!(!s.provider.get_broadcasted_txs().last().unwrap().contains(&late_data()));
}

#[test]
fn late_args_stateful_the_late_value_reaches_the_data_slot_and_the_state_advances() {
    let art = late_state_artifact();
    let mut s = late_state_setup(&art);
    let sg = sigs(&s);
    let late = HashMap::from([(0usize, late_data())]);
    let (txid, _) = s.contract.finalize_call_with_late_args(&s.prepared, &sg, &late, &mut s.provider).expect("finalize");
    assert_eq!(txid.len(), 64);
    assert_covenant_unvalidatable(&s.provider);
    assert_stateful_arg_slot(&s, &late_data());
    assert_eq!(late_state_count(&s.contract), SdkValue::Int(1));
    // The tracked continuation is output 0 of the call, and the tx carries it.
    let utxo = s.contract.get_utxo().cloned().expect("continuation utxo");
    assert_eq!((utxo.txid.as_str(), utxo.output_index), (txid.as_str(), 0));
    assert!(s.provider.get_broadcasted_txs().last().unwrap().contains(&utxo.script));
}

#[test]
fn late_args_stateful_still_refuses_a_length_change() {
    let art = late_state_artifact();
    let mut s = late_state_setup(&art);
    let sg = sigs(&s);
    let before = s.provider.last_validation_report().total;
    let late = HashMap::from([(0usize, late_data() + "ab")]);
    let e = s
        .contract
        .finalize_call_with_late_args(&s.prepared, &sg, &late, &mut s.provider)
        .err()
        .expect("a length change was accepted");
    assert!(e.contains("same byte length"), "got {}", e);
    assert_eq!(s.provider.last_validation_report().total, before, "reached broadcast");
    assert_eq!(late_state_count(&s.contract), SdkValue::Int(0));
}
