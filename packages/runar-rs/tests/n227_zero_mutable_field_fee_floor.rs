//! N-227 (port of sdk:ts N-085): a zero-mutable-field `StatefulSmartContract`
//! call underpays MockProvider's 100 sat/KB fee floor.
//!
//! `AllReadonlyCleanstack` has ZERO mutable fields, so its `state_fields` is
//! empty and `call`'s `is_stateful` is `false` — even though the contract IS
//! `parent_stateful` (parent_class == "StatefulSmartContract") and still
//! auto-injects `checkPreimage` / OP_CODESEPARATOR at method entry (its
//! `claim` method carries a visible `txPreimage` ABI param, so
//! `needs_op_push_tx` is true via `preimage_index.is_some()`). That routes
//! the call through the "stateless" branch (`else if needs_op_push_tx ||
//! !sig_indices.is_empty()`), which — before this fix — never recomputed
//! fee/change from the REAL (final) unlocking script the way the
//! `is_stateful` branch's rebuild does.
//!
//! The injected OP_CODESEPARATOR sits right at method entry, so the BIP-143
//! scriptCode (everything after it) is almost the WHOLE locking script — far
//! bigger than the generic placeholder preimage the earlier sizing pass
//! assumed. The real unlocking script ends up hundreds of bytes bigger than
//! what fee/change were computed against, so the broadcast tx pays less than
//! the fee its own (larger) byte size requires.
//!
//! What this test proves: the Rust SDK's `claim()` call on a
//! zero-mutable-field StatefulSmartContract broadcasts a tx whose actual fee
//! (computed from the REAL broadcast bytes this test parses itself: sum of
//! input satoshis, each input valued by the deploy tx output it spends, minus
//! sum of output satoshis) meets the 100 sat/KB floor `MockProvider`'s fee
//! rate reports.
//!
//! F-0978: this test used to assume that the second input was the seeded
//! 100,000-sat coin. Deploy spends that coin and the call spends the deploy's
//! CHANGE, so the fee it computed was thousands of sats too high and a call
//! missing the N-227 rebuild still passed.
//!
//! What this test does NOT prove: that the rebuilt unlock is a VALID spend of
//! the locking script. `bsv-sdk` refuses the covenant's OP_2MUL, so
//! `MockProvider::broadcast` counts that input as `unvalidatable` and runs
//! only the P2PKH funding input (asserted below); the Go port of this test
//! runs both. It also does not prove the same fix in TypeScript (already fixed,
//! N-085), Go, Python, Zig, Ruby or Java — each tier is a separate item
//! slot. It also does not prove anything about continuation-bearing
//! (non-empty `state_fields`) stateful calls, which already take the
//! `is_stateful` branch and were unaffected by this bug, nor about a
//! zero-mutable-field call that also merges `additional_contract_inputs`
//! (N-258 made that merge work; the sibling test in this file pins the
//! narrowed fail-closed guard).

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::{CallOptions, DeployOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo};

const SIGNER_KEY: &str = "0000000000000000000000000000000000000000000000000000000000000003";

const SRC: &str = r#"
class AllReadonlyCleanstack extends StatefulSmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  public claim(sig: Sig): void {
    const ownerCopy = this.owner;
    assert(checkSig(sig, this.owner));
  }
}
"#;

fn artifact() -> RunarArtifact {
    let a = runar_compiler_rust::compile_from_source_str(SRC, Some("AllReadonlyCleanstack.runar.ts"))
        .expect("compile AllReadonlyCleanstack");
    serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap()
}

/// Minimal raw-tx hex parser: just enough to read each input's outpoint and
/// each output's satoshis. Deliberately independent of the `bsv-sdk` crate's internal types
/// so this test does not depend on which fields that crate happens to expose
/// publicly — it reads the standard non-segwit Bitcoin tx wire format
/// directly off the bytes the SDK broadcast.
struct ParsedTx {
    /// (prev txid in display order, prev output index)
    outpoints: Vec<(String, usize)>,
    output_satoshis: Vec<i64>,
}

fn decode_hex(hex_str: &str) -> Vec<u8> {
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn parse_tx(hex_str: &str) -> ParsedTx {
    let bytes = decode_hex(hex_str);
    let mut pos = 0usize;

    fn read_varint(bytes: &[u8], pos: &mut usize) -> u64 {
        let first = bytes[*pos];
        *pos += 1;
        match first {
            0xfd => {
                let v = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]) as u64;
                *pos += 2;
                v
            }
            0xfe => {
                let v = u32::from_le_bytes([
                    bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3],
                ]) as u64;
                *pos += 4;
                v
            }
            0xff => {
                let v = u64::from_le_bytes([
                    bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3],
                    bytes[*pos + 4], bytes[*pos + 5], bytes[*pos + 6], bytes[*pos + 7],
                ]);
                *pos += 8;
                v
            }
            n => n as u64,
        }
    }

    pos += 4; // version
    let input_count = read_varint(&bytes, &mut pos) as usize;
    let mut outpoints = Vec::new();
    for _ in 0..input_count {
        let txid: String = bytes[pos..pos + 32].iter().rev().map(|b| format!("{:02x}", b)).collect();
        pos += 32;
        let vout = u32::from_le_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]]);
        pos += 4;
        outpoints.push((txid, vout as usize));
        let script_len = read_varint(&bytes, &mut pos) as usize;
        pos += script_len;
        pos += 4; // sequence
    }
    let output_count = read_varint(&bytes, &mut pos) as usize;
    let mut output_satoshis = Vec::new();
    for _ in 0..output_count {
        let sats = i64::from_le_bytes([
            bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3],
            bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7],
        ]);
        output_satoshis.push(sats);
        pos += 8;
        let script_len = read_varint(&bytes, &mut pos) as usize;
        pos += script_len;
    }

    ParsedTx { outpoints, output_satoshis }
}

#[test]
fn claim_on_all_readonly_cleanstack_pays_fee_floor() {
    let art = artifact();

    // Sanity on the premise: zero mutable state fields, but still a real
    // StatefulSmartContract (auto-injects checkPreimage).
    assert_eq!(art.parent_class.as_deref(), Some("StatefulSmartContract"));
    assert!(art.state_fields.as_ref().map(|v| v.is_empty()).unwrap_or(true));

    let signer = LocalSigner::new(SIGNER_KEY).unwrap();
    let address = signer.get_address().unwrap();
    let mut provider = MockProvider::testnet(); // broadcast validation default-on
    provider.add_utxo(&address, Utxo {
        txid: "aa".repeat(32),
        output_index: 0,
        satoshis: 100_000,
        script: build_p2pkh_script(&address),
    });

    let mut contract = RunarContract::new(art, vec![SdkValue::Bytes(signer.get_public_key().unwrap())]);
    let (deploy_txid, _) = contract
        .deploy(&mut provider, &signer, &DeployOptions {
            satoshis: 5_000,
            change_address: Some(address.clone()),
            funding_signer: None,
            acknowledge_unsound: vec![],
        })
        .expect("deploy");

    // claim(sig, txPreimage): both auto-resolved. is_stateful is false here,
    // so neither param is hidden from the caller — mirrors the TS N-085
    // repro's [null, null].
    let (_, _tx) = contract
        .call("claim", &[SdkValue::Auto, SdkValue::Auto], &mut provider, &signer, None)
        .expect("call claim");

    let txs = provider.get_broadcasted_txs();
    assert_eq!(txs.len(), 2, "expected a deploy and a call broadcast");
    let deploy_tx = parse_tx(&txs[0]);
    let call_hex = &txs[1];
    let parsed = parse_tx(call_hex);

    // The covenant input is the one bsv-sdk cannot run (see the header).
    let report = provider.last_validation_report();
    assert_eq!((report.validated, report.unvalidatable, report.unknown), (1, 1, 0));

    // Total input value: every coin the call can spend is an output of the
    // deploy tx (the contract coin and the deploy change), so look each input
    // up there. MockProvider names a broadcast by the txid deploy returned.
    let total_in: i64 = parsed
        .outpoints
        .iter()
        .map(|(txid, vout)| {
            assert_eq!(txid, &deploy_txid, "the call spends a coin the deploy did not create");
            deploy_tx.output_satoshis[*vout]
        })
        .sum();

    let actual_fee = total_in - parsed.output_satoshis.iter().sum::<i64>();
    let fee_rate = 100i64; // MockProvider::testnet() default fee rate
    let tx_size_bytes = (call_hex.len() / 2) as i64;
    let required_fee = ((tx_size_bytes * fee_rate) as f64 / 1000.0).ceil() as i64;

    assert!(
        actual_fee >= required_fee,
        "fee too low: paid {} sats, required >= {} sats (tx size {} bytes, fee rate {} sat/KB)",
        actual_fee, required_fee, tx_size_bytes, fee_rate,
    );
}

const P2PK_ONLY_SRC: &str = r#"
class P2PKOnly extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public unlock(sig: Sig): void { assert(checkSig(sig, this.owner)); }
}
"#;

/// N-227 Part 2, retargeted by N-258 (user decision R99): a call that spends
/// `additional_contract_inputs` on a path with NO real per-input unlock
/// builder must fail closed rather than broadcast an invalid tx.
///
/// N-227 originally pinned this on the zero-mutable-field
/// AllReadonlyCleanstack. N-258 gave that path real per-input unlocks
/// (`n258_zero_mutable_field_merge.rs` pins the merge tx to the TS vector that
/// @bsv/sdk Spend accepts) and narrowed the guard to the paths that still
/// only have the SIZING placeholder: a plain SmartContract (no auto-injected
/// checkPreimage) or a caller-supplied preimage. This pins the plain
/// SmartContract case. Both contract outpoints are known to the provider, so
/// the error can only come from the guard. Does NOT prove the
/// caller-supplied-preimage case.
#[test]
fn merge_without_per_input_unlock_builder_is_refused() {
    let a = runar_compiler_rust::compile_from_source_str(P2PK_ONLY_SRC, Some("P2PKOnly.runar.ts"))
        .expect("compile P2PKOnly");
    let art: RunarArtifact = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
    assert_eq!(art.parent_class.as_deref(), Some("SmartContract"));

    let signer = LocalSigner::new(SIGNER_KEY).unwrap();
    let address = signer.get_address().unwrap();
    let pub_key = signer.get_public_key().unwrap();
    let locking_hex = RunarContract::new(art.clone(), vec![SdkValue::Bytes(pub_key)]).get_locking_script();
    let primary = Utxo { txid: "aa".repeat(32), output_index: 0, satoshis: 5_000, script: locking_hex.clone() };
    let extra = Utxo { txid: "cc".repeat(32), output_index: 1, satoshis: 7_000, script: locking_hex.clone() };

    let mut provider = MockProvider::testnet();
    provider.add_utxo(&address, Utxo {
        txid: "bb".repeat(32),
        output_index: 0,
        satoshis: 100_000,
        script: build_p2pkh_script(&address),
    });
    provider.add_contract_utxo(&locking_hex, primary.clone());
    provider.add_contract_utxo(&format!("{}:extra", locking_hex), extra.clone());

    let mut contract = RunarContract::from_utxo(art, &primary).expect("from_utxo");
    let opts = CallOptions {
        additional_contract_inputs: Some(vec![extra]),
        ..Default::default()
    };
    let result = contract.call("unlock", &[SdkValue::Auto], &mut provider, &signer, Some(&opts));
    let err = result.expect_err("expected the additional_contract_inputs guard to refuse");
    assert!(err.contains("additional_contract_inputs is not supported"), "unexpected error: {}", err);
    assert!(provider.get_broadcasted_txs().is_empty());
}
