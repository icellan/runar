//! F-0143 (AG-BUG-045, Rust half): a stateful method whose ABI carries
//! `usesCodePart: true` (issue #100: a terminal method on a VARIABLE-LENGTH-STATE
//! contract reads its mutable properties through `_codePart`) must push
//! `_codePart` in its unlocking script, and `prepare_call` must build that same
//! unlock -- `finalize_call` already rebuilds input 0 with
//! `prepared.method_uses_code_part`.
//!
//! Two sites in `prepare_call_inner` disagreed with finalize:
//!   1. `prepare_call_terminal` built the stateful unlock with no `_codePart`,
//!      so `PreparedCall.tx_hex` (what an external signer or fee planner sees)
//!      was 1865 bytes against the 3406-byte tx actually broadcast. The broadcast
//!      bytes were already right (BIP-143 does not cover input scriptSigs).
//!   2. The funded (non-terminal-outputs) path gated `code_part_for_prefix` on
//!      `method_has_continuation` instead of `method_uses_code_part`. For the
//!      `burn` method below that dropped `_codePart` from the unlock the change
//!      output was sized against, then finalize added it back: the broadcast tx
//!      was 5108 bytes paying 357 sats (fee rate 100 sat/KB needs 511), i.e. an
//!      underpaid, relay-rejected transaction with a different sighash from TS.
//!
//! Vectors were produced by the real TS compiler + runar-sdk (not hand-written):
//!   - terminal: packages/runar-py/tests/testdata/f0142-varvault-terminal.json
//!     (shared with the Python F-0142 test),
//!   - funded: tests/fixtures/f0143-varvault-funded-burn.json.
//! Both broadcast txs were accepted by the TS MockProvider, which replays every
//! input through @bsv/sdk `Spend`.
//!
//! Proves: Rust `prepare_call` yields the same tx bytes and sighash as TS for
//! both paths, Rust `call` broadcasts the same bytes TS validated, and the funded
//! call pays at least the provider fee rate on the tx it broadcasts.
//!
//! Does not prove: on-chain acceptance by a node, or script execution by the
//! Rust MockProvider -- `bsv-sdk` cannot run the OP_2MUL covenant (counted
//! unvalidatable, see mock_broadcast_validation.rs), so script validity rests
//! on byte equality with the TS-validated transactions.

use runar_lang::sdk::script_utils::build_p2pkh_script;
use runar_lang::sdk::types::{RunarArtifact, TerminalOutput};
use runar_lang::sdk::{CallOptions, LocalSigner, MockProvider, RunarContract, SdkValue, Signer, Utxo};

fn load(path: &str) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn terminal_vector() -> serde_json::Value {
    load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../runar-py/tests/testdata/f0142-varvault-terminal.json"
    ))
}

fn funded_vector() -> serde_json::Value {
    load(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/f0143-varvault-funded-burn.json"))
}

fn s<'a>(v: &'a serde_json::Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

/// Restore the deployed VarVault (data = aabbcc) at 11*32:0 / 10_000 sats.
/// `funded` also gives the signer a 50_000-sat P2PKH UTXO at 22*32:1.
fn setup(funded: bool) -> (RunarContract, MockProvider, LocalSigner) {
    let v = terminal_vector();
    let artifact: RunarArtifact = serde_json::from_value(v["artifact"].clone()).unwrap();
    let burn = artifact.abi.methods.iter().find(|m| m.name == "burn").unwrap();
    assert_eq!(burn.uses_code_part, Some(true));
    assert_eq!(burn.is_terminal, Some(true));
    let signer = LocalSigner::new(&format!("{}01", "00".repeat(31))).unwrap();
    let pub_hex = signer.get_public_key().unwrap();
    assert_eq!(pub_hex, s(&v, "pub"));
    let lock = RunarContract::new(
        artifact.clone(),
        vec![SdkValue::Bytes("aabbcc".into()), SdkValue::Bytes(pub_hex)],
    )
    .get_locking_script();
    assert_eq!(lock, s(&v, "lock"));
    let utxo = Utxo { txid: "11".repeat(32), output_index: 0, satoshis: 10_000, script: lock };
    let mut provider = MockProvider::testnet();
    provider.add_contract_utxo("x", utxo.clone());
    if funded {
        let addr = signer.get_address().unwrap();
        provider.add_utxo(&addr, Utxo {
            txid: "22".repeat(32),
            output_index: 1,
            satoshis: 50_000,
            script: build_p2pkh_script(&addr),
        });
    }
    (RunarContract::from_utxo(artifact, &utxo).unwrap(), provider, signer)
}

fn terminal_opts(signer: &LocalSigner) -> CallOptions {
    CallOptions {
        terminal_outputs: Some(vec![TerminalOutput {
            script_hex: build_p2pkh_script(&signer.get_public_key().unwrap()),
            satoshis: 9_000,
        }]),
        ..Default::default()
    }
}

/// (input value - output value, tx byte size) of the funded burn tx.
fn fee_and_size(tx_hex: &str) -> (i64, usize) {
    let b: Vec<u8> = (0..tx_hex.len()).step_by(2).map(|i| u8::from_str_radix(&tx_hex[i..i + 2], 16).unwrap()).collect();
    let mut p = 4usize;
    let vi = |b: &[u8], p: &mut usize| -> usize {
        let f = b[*p];
        *p += 1;
        match f {
            0xfd => { let v = u16::from_le_bytes([b[*p], b[*p + 1]]) as usize; *p += 2; v }
            0xfe => { let v = u32::from_le_bytes([b[*p], b[*p + 1], b[*p + 2], b[*p + 3]]) as usize; *p += 4; v }
            n => n as usize,
        }
    };
    let n_in = vi(&b, &mut p);
    for _ in 0..n_in {
        p += 36;
        let l = vi(&b, &mut p);
        p += l + 4;
    }
    let n_out = vi(&b, &mut p);
    let mut out_sum = 0i64;
    for _ in 0..n_out {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[p..p + 8]);
        out_sum += i64::from_le_bytes(a);
        p += 8;
        let l = vi(&b, &mut p);
        p += l;
    }
    (10_000 + 50_000 - out_sum, b.len())
}

#[test]
fn f0143_terminal_prepare_pushes_code_part_like_ts() {
    let v = terminal_vector();
    let (mut c, mut provider, signer) = setup(false);
    let opts = terminal_opts(&signer);
    let p = c.prepare_call("burn", &[SdkValue::Auto], &mut provider, &signer, Some(&opts)).unwrap();
    // The prepared tx must be the tx finalize broadcasts, up to the DER
    // signature length against its 72-byte placeholder (at most 2 bytes).
    let (mut c2, mut provider2, signer2) = setup(false);
    c2.call("burn", &[SdkValue::Auto], &mut provider2, &signer2, Some(&opts)).unwrap();
    let broadcast_len = provider2.get_broadcasted_txs()[0].len() / 2;
    let prepared_len = p.tx_hex.len() / 2;
    assert!(
        prepared_len.abs_diff(broadcast_len) <= 2,
        "prepared tx is {prepared_len} bytes, broadcast tx {broadcast_len}"
    );
    assert_eq!(
        p.tx_hex.len() / 2,
        s(&v, "preparedTxHex").len() / 2,
        "prepared terminal tx size differs from TS: the _codePart push is missing"
    );
    assert_eq!(p.tx_hex, s(&v, "preparedTxHex"));
    assert_eq!(p.sighash, s(&v, "sighash"));
}

#[test]
fn f0143_terminal_broadcast_matches_ts() {
    let v = terminal_vector();
    let (mut c, mut provider, signer) = setup(false);
    let opts = terminal_opts(&signer);
    c.call("burn", &[SdkValue::Auto], &mut provider, &signer, Some(&opts)).unwrap();
    assert_eq!(provider.get_broadcasted_txs(), &[s(&v, "broadcastTxHex").to_string()]);
}

#[test]
fn f0143_funded_burn_prepare_and_broadcast_match_ts_and_pay_fee() {
    let v = funded_vector();
    let (mut c, mut provider, signer) = setup(true);
    let p = c.prepare_call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap();

    let (mut c, mut provider, signer) = setup(true);
    c.call("burn", &[SdkValue::Auto], &mut provider, &signer, None).unwrap();
    let broadcast = provider.get_broadcasted_txs()[0].clone();
    // The change output is sized from the prepared tx; it must be the tx that
    // is broadcast, up to DER signature length variance (at most 2 bytes).
    let (prepared_len, broadcast_len) = (p.tx_hex.len() / 2, broadcast.len() / 2);
    assert!(
        prepared_len.abs_diff(broadcast_len) <= 2,
        "prepared tx (fee basis) is {prepared_len} bytes, broadcast tx {broadcast_len}"
    );
    assert_eq!(
        p.tx_hex.len() / 2,
        s(&v, "preparedTxHex").len() / 2,
        "prepared tx size differs from TS: the _codePart push is missing"
    );
    assert_eq!(p.tx_hex, s(&v, "preparedTxHex"));
    assert_eq!(p.sighash, s(&v, "sighash"));

    let (fee, size) = fee_and_size(&broadcast);
    // MockProvider fee rate: 100 sat/KB.
    let min_fee = ((size as i64) * 100 + 999) / 1000;
    assert!(fee >= min_fee, "broadcast tx is {size} bytes but pays {fee} sats (< {min_fee})");
    assert_eq!(broadcast, s(&v, "broadcastTxHex"));
}
