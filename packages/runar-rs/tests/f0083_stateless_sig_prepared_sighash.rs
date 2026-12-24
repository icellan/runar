//! F-0083: `prepare_call` returned an EMPTY `sighash` for a stateless method
//! with `Sig` params and no `checkPreimage` (P2PKH unlock, multisig), so an
//! external signer driving `prepare_call` / `finalize_call` had nothing to
//! sign.
//!
//! Proves: `PreparedCall.sighash` is hash256 of the BIP-143 ALL|FORKID
//! preimage of input 0 over the FULL locking script (the preimage is built by
//! the SDK's hand-written BIP-143, which `bip143_interop.rs` pins against
//! @bsv/sdk vectors); a `signHash` wallet signing it directly yields a tx the
//! default-on MockProvider gate executes through `bsv-sdk`'s `Spend` and
//! accepts on every input (asserted via `last_validation_report`) for P2PKH,
//! two-Sig, the Sig-only method of a contract whose OTHER method uses
//! checkPreimage (Mixed), and the terminal-output prepare path; the P2PKH,
//! terminal P2PKH and Mixed txs are byte-identical to what `call()`
//! broadcasts with the same key (RFC 6979).
//! Does not prove: the stateless WITH-checkPreimage digest (unchanged).

use std::collections::HashMap;

use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{
    CallOptions, DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, TerminalOutput, Utxo,
};

const KEY_A: &str = "0000000000000000000000000000000000000000000000000000000000000007";
const KEY_B: &str = "0000000000000000000000000000000000000000000000000000000000000009";

const P2PKH_SRC: &str = r#"
class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;
  constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
  public unlock(sig: Sig, pubKey: PubKey): void {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
"#;

const TWO_SIG_SRC: &str = r#"
class TwoSig extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
  public unlock(sigA: Sig, sigB: Sig): void {
    assert(checkSig(sigA, this.a));
    assert(checkSig(sigB, this.b));
  }
}
"#;

const MIXED_SRC: &str = r#"
class Mixed extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public cov(txPreimage: SigHashPreimage): void {
    assert(checkPreimage(txPreimage));
  }
  public a(sig: Sig): void {
    assert(checkSig(sig, this.owner));
  }
}
"#;

fn compile(src: &str, name: &str) -> RunarArtifact {
    let art = runar_compiler_rust::compile_from_source_str(src, Some(name)).expect("compile");
    serde_json::from_str(&serde_json::to_string(&art).unwrap()).unwrap()
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

fn bytes_to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn pubkey(key: &str) -> String {
    LocalSigner::new(key).unwrap().get_public_key().unwrap()
}

/// Deploy, then hand back a fresh call provider that knows the contract
/// outpoint (so its fail-closed gate executes input 0) plus a funding coin.
fn deploy(art: &RunarArtifact, ctor: Vec<SdkValue>) -> (RunarContract, MockProvider, LocalSigner) {
    let signer = LocalSigner::new(KEY_A).unwrap();
    let address = signer.get_address().unwrap();
    let mut dp = MockProvider::testnet();
    dp.add_utxo(&address, Utxo { txid: "ab".repeat(32), output_index: 0, satoshis: 500_000, script: build_p2pkh_script(&address) });
    let mut contract = RunarContract::new(art.clone(), ctor);
    contract
        .deploy(&mut dp, &signer, &DeployOptions { satoshis: 50_000, change_address: None, funding_signer: None, acknowledge_unsound: vec![] })
        .expect("deploy");
    let mut cp = MockProvider::testnet();
    cp.add_utxo(&address, Utxo { txid: "bb".repeat(32), output_index: 1, satoshis: 500_000, script: build_p2pkh_script(&address) });
    let u = contract.get_utxo().unwrap().clone();
    cp.add_contract_utxo(&u.script.clone(), u);
    (contract, cp, signer)
}

fn expected_digest(tx_hex: &str, utxo: &Utxo) -> [u8; 32] {
    let pre = runar_lang::sdk::oppushtx::compute_op_push_tx_preimage_with_code_sep_sighash(
        tx_hex, 0, &utxo.script, utxo.satoshis, -1, 0x41,
    )
    .expect("ALL|FORKID preimage");
    Sha256::digest(Sha256::digest(hex_to_bytes(&pre))).into()
}

fn sign_direct(key: &str, digest: &[u8]) -> (Signature, String) {
    let sk = SigningKey::from_slice(&hex_to_bytes(key)).unwrap();
    let (raw, _): (Signature, _) = sk.sign_prehash(digest).unwrap();
    let sig = raw.normalize_s();
    let mut der = sig.to_der().as_bytes().to_vec();
    der.push(0x41);
    (sig, bytes_to_hex(&der))
}

/// prepare -> assert digest -> sign directly with `keys` -> finalize. Returns
/// the broadcast tx hex.
fn prepare_sign_finalize(
    contract: &mut RunarContract, provider: &mut MockProvider, signer: &LocalSigner,
    method: &str, args: &[SdkValue], keys: &[&str],
) -> String {
    let utxo = contract.get_utxo().unwrap().clone();
    let prepared = contract.prepare_call(method, args, provider, signer, None).expect("prepare_call");
    assert_eq!(prepared.sig_indices.len(), keys.len(), "sig_indices {:?}", prepared.sig_indices);
    let want = expected_digest(&prepared.tx_hex, &utxo);
    assert_eq!(prepared.sighash, bytes_to_hex(&want), "PreparedCall.sighash must be the input-0 ALL|FORKID digest");
    let mut sigs = HashMap::new();
    for (i, idx) in prepared.sig_indices.iter().enumerate() {
        let (sig, hex) = sign_direct(keys[i], &hex_to_bytes(&prepared.sighash));
        let vk = VerifyingKey::from_sec1_bytes(&hex_to_bytes(&pubkey(keys[i]))).unwrap();
        assert!(vk.verify_prehash(&want, &sig).is_ok());
        sigs.insert(*idx, hex);
    }
    contract.finalize_call(&prepared, &sigs, provider).expect("finalize_call");
    provider.get_broadcasted_txs().last().unwrap().clone()
}

#[test]
fn p2pkh_prepared_sighash_matches_call() {
    let art = compile(P2PKH_SRC, "P2PKH.runar.ts");
    let pkh = bytes_to_hex(&runar_lang::prelude::hash160(&hex_to_bytes(&pubkey(KEY_A))));
    let args = [SdkValue::Auto, SdkValue::Auto];

    let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pkh.clone())]);
    let ext_tx = prepare_sign_finalize(&mut c, &mut p, &s, "unlock", &args, &[KEY_A]);
    let report = p.last_validation_report();
    assert_eq!(report.validated, report.total, "every input must be executed by Spend: {:?}", report);

    let (mut c2, mut p2, s2) = deploy(&art, vec![SdkValue::Bytes(pkh)]);
    c2.call("unlock", &args, &mut p2, &s2, None).expect("call");
    assert_eq!(&ext_tx, p2.get_broadcasted_txs().last().unwrap(), "finalize_call tx must equal call() tx");
}

#[test]
fn two_sig_prepared_sighash_validates() {
    let art = compile(TWO_SIG_SRC, "TwoSig.runar.ts");
    let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pubkey(KEY_A)), SdkValue::Bytes(pubkey(KEY_B))]);
    prepare_sign_finalize(&mut c, &mut p, &s, "unlock", &[SdkValue::Auto, SdkValue::Auto], &[KEY_A, KEY_B]);
    let report = p.last_validation_report();
    assert_eq!(report.validated, report.total, "every input must be executed by Spend: {:?}", report);
}

#[test]
fn mixed_sig_only_method_prepared_sighash() {
    let art = compile(MIXED_SRC, "Mixed.runar.ts");
    let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pubkey(KEY_A))]);
    let ext_tx = prepare_sign_finalize(&mut c, &mut p, &s, "a", &[SdkValue::Auto], &[KEY_A]);
    let report = p.last_validation_report();
    assert_eq!(report.validated, report.total, "every input must be executed by Spend: {:?}", report);

    let (mut c2, mut p2, s2) = deploy(&art, vec![SdkValue::Bytes(pubkey(KEY_A))]);
    c2.call("a", &[SdkValue::Auto], &mut p2, &s2, None).expect("call");
    assert_eq!(&ext_tx, p2.get_broadcasted_txs().last().unwrap(), "finalize_call tx must equal call() tx");
}

#[test]
fn p2pkh_terminal_prepared_sighash_matches_call() {
    let art = compile(P2PKH_SRC, "P2PKH.runar.ts");
    let pkh = bytes_to_hex(&runar_lang::prelude::hash160(&hex_to_bytes(&pubkey(KEY_A))));
    let addr = LocalSigner::new(KEY_A).unwrap().get_address().unwrap();
    let opts = CallOptions {
        terminal_outputs: Some(vec![TerminalOutput { script_hex: build_p2pkh_script(&addr), satoshis: 40_000 }]),
        ..Default::default()
    };
    let args = [SdkValue::Auto, SdkValue::Auto];

    let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pkh.clone())]);
    let utxo = c.get_utxo().unwrap().clone();
    let prepared = c.prepare_call("unlock", &args, &mut p, &s, Some(&opts)).expect("prepare_call");
    assert_eq!(prepared.sighash, bytes_to_hex(&expected_digest(&prepared.tx_hex, &utxo)), "terminal sighash");
    let (_, sig_hex) = sign_direct(KEY_A, &hex_to_bytes(&prepared.sighash));
    let mut sigs = HashMap::new();
    sigs.insert(prepared.sig_indices[0], sig_hex);
    c.finalize_call(&prepared, &sigs, &mut p).expect("finalize_call");
    let report = p.last_validation_report();
    assert_eq!(report.validated, report.total, "every input must be executed by Spend: {:?}", report);

    let (mut c2, mut p2, s2) = deploy(&art, vec![SdkValue::Bytes(pkh)]);
    c2.call("unlock", &args, &mut p2, &s2, Some(&opts)).expect("call");
    assert_eq!(p.get_broadcasted_txs().last(), p2.get_broadcasted_txs().last());
}

// F1 (review r1): a stateless method with no SigHashPreimage param that still
// EXECUTES an OP_CODESEPARATOR (checkPreimage on a ByteString) needs the
// post-separator subscript, which the SDK cannot determine without a covenant
// preimage. prepare_call must leave `sighash` EMPTY (fail closed) on both
// prepare paths. Only the CALLED method's separators count: Sig-only methods
// before, between and after other methods' separators (behind a
// constructor-arg push) keep their digest and Spend accepts their spends.
// Does not prove: the parent_stateful arm of the helper (unreachable here).
const F1_SRC: &str = r#"
class F1 extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public a(pre: ByteString, sig: Sig): void {
    assert(checkPreimage(pre));
    assert(checkSig(sig, this.owner));
  }
}
"#;

const ORDER_SRC: &str = r#"
class Order extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public first(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  public cov(txPreimage: SigHashPreimage): void { assert(checkPreimage(txPreimage)); }
  public mid(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  public f1(pre: ByteString, sig: Sig): void {
    assert(checkPreimage(pre));
    assert(checkSig(sig, this.owner));
  }
  public last(sig: Sig): void { assert(checkSig(sig, this.owner)); }
}
"#;

fn assert_empty_both_paths(c: &mut RunarContract, p: &mut MockProvider, s: &LocalSigner, method: &str) {
    let args = [SdkValue::Bytes("00".into()), SdkValue::Auto];
    let prepared = c.prepare_call(method, &args, p, s, None).expect("prepare_call");
    assert_eq!(prepared.sig_indices, vec![1]);
    assert_eq!(prepared.sighash, "", "{method}: method executes an OP_CODESEPARATOR with no covenant preimage");
    let addr = s.get_address().unwrap();
    let opts = CallOptions {
        terminal_outputs: Some(vec![TerminalOutput { script_hex: build_p2pkh_script(&addr), satoshis: 40_000 }]),
        ..Default::default()
    };
    let term = c.prepare_call(method, &args, p, s, Some(&opts)).expect("terminal prepare_call");
    assert_eq!(term.sighash, "", "{method}: terminal sighash must stay empty");
}

#[test]
fn f1_single_method_code_separator_fails_closed() {
    let art = compile(F1_SRC, "F1.runar.ts");
    assert_eq!(art.code_separator_indices.as_ref().map(|v| v.len()), Some(1), "fixture");
    let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pubkey(KEY_A))]);
    assert_empty_both_paths(&mut c, &mut p, &s, "a");
}

#[test]
fn order_only_called_method_separators_count() {
    let art = compile(ORDER_SRC, "Order.runar.ts");
    assert_eq!(art.code_separator_indices.as_ref().map(|v| v.len()), Some(2), "fixture");
    for m in ["first", "mid", "last"] {
        let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pubkey(KEY_A))]);
        prepare_sign_finalize(&mut c, &mut p, &s, m, &[SdkValue::Auto], &[KEY_A]);
        let report = p.last_validation_report();
        assert_eq!(report.validated, report.total, "{m}: every input must be executed by Spend: {:?}", report);
    }
    let (mut c, mut p, s) = deploy(&art, vec![SdkValue::Bytes(pubkey(KEY_A))]);
    assert_empty_both_paths(&mut c, &mut p, &s, "f1");
}
