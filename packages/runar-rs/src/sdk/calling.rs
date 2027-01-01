//! Transaction construction for contract method invocation.

use super::types::{RunarArtifact, Utxo};
use super::script_utils::try_build_p2pkh_script;
use super::deployment::{
    to_little_endian_32, to_little_endian_64, encode_varint, reverse_hex,
    check_change_script, check_fee_rate,
};

/// A contract output specification (script + satoshis).
pub struct ContractOutput {
    pub script: String,
    pub satoshis: i64,
}

/// An additional contract input with its own unlocking script (for merge).
pub struct AdditionalContractInput {
    pub utxo: Utxo,
    pub unlocking_script: String,
}

/// Extended options for `build_call_transaction`.
pub struct CallTxOptions {
    /// Multiple contract outputs (replaces single newLockingScript).
    pub contract_outputs: Option<Vec<ContractOutput>>,
    /// Additional contract inputs with their own unlocking scripts (for merge).
    pub additional_contract_inputs: Option<Vec<AdditionalContractInput>>,
    /// Data outputs declared via `this.addDataOutput(...)` in the method
    /// body. Emitted between the contract (state) outputs and the change
    /// output, in declaration order — matching the order the compiler's
    /// auto-injected continuation-hash check expects.
    pub data_outputs: Option<Vec<ContractOutput>>,
    /// Override the call tx's nLockTime. `None` → defaults to `0` (legacy).
    /// `Some(N)` writes `N` as little-endian `u32` in the locktime field.
    /// Required for contracts that assert `extractLocktime(preimage) >= deadline`.
    pub locktime: Option<u32>,
    /// Override the nSequence written onto every input (issue #131). `None` →
    /// `0xfffffffe` when a non-zero locktime is set (so nLockTime is
    /// consensus-enforced), else `0xffffffff` (final, legacy).
    pub sequence: Option<u32>,
    /// nVersion of the call tx, from [`call_tx_version`]. `None` → 1.
    pub version: Option<u32>,
}

/// The nVersion a call to `method_name` needs. A method with `bindingVariant`
/// "all" derives a signature that nodes accept only above version 1 (F-0901);
/// every other spend stays at version 1.
pub fn call_tx_version(artifact: &RunarArtifact, method_name: &str) -> u32 {
    let method = artifact.abi.methods.iter().find(|m| m.is_public && m.name == method_name);
    if method.and_then(|m| m.binding_variant.as_deref()) == Some("all") { 2 } else { 1 }
}

/// Resolve the nSequence for a call tx's inputs (issue #131).
///
/// An all-`0xffffffff` input set makes nLockTime a consensus no-op, so a
/// locktime-gated method would be script-enforced (via extractLocktime) yet
/// NOT consensus-enforced. When a non-zero locktime is set we therefore default
/// every input to `0xfffffffe` (non-final, enforceable). Explicit `sequence`
/// always wins; with no/zero locktime we keep the legacy `0xffffffff`.
///
/// Shared by `build_call_transaction_ext` and the terminal-path tx builder so
/// both sites stay byte-consistent.
pub fn resolve_input_sequence(locktime: Option<u32>, sequence: Option<u32>) -> u32 {
    if let Some(s) = sequence {
        return s;
    }
    if let Some(lt) = locktime {
        if lt != 0 {
            return 0xffff_fffe;
        }
    }
    0xffff_ffff
}

/// Build a raw transaction that spends a contract UTXO (method call).
///
/// The transaction:
/// - Input 0: the current contract UTXO with the given unlocking script.
/// - Additional contract inputs (if provided via options): with their own unlock scripts.
/// - Additional P2PKH funding inputs if provided.
/// - Contract outputs (multi-output or single continuation).
/// - Last output (optional): change.
///
/// Returns the transaction hex (with unlocking script for input 0 already
/// placed), the total input count, and the change amount.
pub fn build_call_transaction(
    current_utxo: &Utxo,
    unlocking_script: &str,
    new_locking_script: Option<&str>,
    new_satoshis: Option<i64>,
    change_address: Option<&str>,
    change_script: Option<&str>,
    additional_utxos: Option<&[Utxo]>,
    fee_rate: Option<i64>,
) -> Result<(String, usize, i64), String> {
    build_call_transaction_ext(
        current_utxo,
        unlocking_script,
        new_locking_script,
        new_satoshis,
        change_address,
        change_script,
        additional_utxos,
        fee_rate,
        None,
    )
}

/// Extended version of `build_call_transaction` with support for multi-output
/// and additional contract inputs.
pub fn build_call_transaction_ext(
    current_utxo: &Utxo,
    unlocking_script: &str,
    new_locking_script: Option<&str>,
    new_satoshis: Option<i64>,
    change_address: Option<&str>,
    change_script: Option<&str>,
    additional_utxos: Option<&[Utxo]>,
    fee_rate: Option<i64>,
    options: Option<&CallTxOptions>,
) -> Result<(String, usize, i64), String> {
    check_fee_rate("buildCallTransaction", fee_rate)?;
    let extra_contract_inputs = options
        .and_then(|o| o.additional_contract_inputs.as_ref())
        .map(|v| v.as_slice())
        .unwrap_or(&[]);
    let p2pkh_utxos = additional_utxos.unwrap_or(&[]);

    // Collect all input UTXOs for total calculation
    let mut all_utxos = vec![current_utxo.clone()];
    for ci in extra_contract_inputs {
        all_utxos.push(ci.utxo.clone());
    }
    all_utxos.extend_from_slice(p2pkh_utxos);

    let total_input: i64 = all_utxos.iter().map(|u| u.satoshis).sum();

    // Determine contract outputs: multi-output takes priority over single
    let contract_outputs: Vec<ContractOutput> = if let Some(cos) = options.and_then(|o| o.contract_outputs.as_ref()) {
        // Already provided externally — borrow as references for output
        cos.iter().map(|co| ContractOutput { script: co.script.clone(), satoshis: co.satoshis }).collect()
    } else if let Some(nls) = new_locking_script {
        vec![ContractOutput {
            script: nls.to_string(),
            satoshis: new_satoshis.unwrap_or(current_utxo.satoshis),
        }]
    } else {
        vec![]
    };

    let data_outputs: Vec<ContractOutput> = if let Some(dos) = options.and_then(|o| o.data_outputs.as_ref()) {
        dos.iter().map(|co| ContractOutput { script: co.script.clone(), satoshis: co.satoshis }).collect()
    } else {
        vec![]
    };

    let contract_output_sats: i64 =
        contract_outputs.iter().map(|o| o.satoshis).sum::<i64>()
            + data_outputs.iter().map(|o| o.satoshis).sum::<i64>();

    // Estimate fee using actual script sizes
    let unlock_byte_len = unlocking_script.len() / 2;
    let input0_size = 32 + 4 + varint_byte_size(unlock_byte_len) + unlock_byte_len as i64 + 4;
    let mut extra_contract_inputs_size: i64 = 0;
    for ci in extra_contract_inputs {
        let ci_byte_len = ci.unlocking_script.len() / 2;
        extra_contract_inputs_size += 32 + 4 + varint_byte_size(ci_byte_len) + ci_byte_len as i64 + 4;
    }
    let p2pkh_inputs_size = p2pkh_utxos.len() as i64 * 148;
    let inputs_size = input0_size + extra_contract_inputs_size + p2pkh_inputs_size;

    let mut outputs_size: i64 = 0;
    for co in &contract_outputs {
        let co_byte_len = co.script.len() / 2;
        outputs_size += 8 + varint_byte_size(co_byte_len) + co_byte_len as i64;
    }
    for do_ in &data_outputs {
        let do_byte_len = do_.script.len() / 2;
        outputs_size += 8 + varint_byte_size(do_byte_len) + do_byte_len as i64;
    }
    let has_change_target = change_address.is_some() || change_script.is_some();
    if has_change_target {
        outputs_size += 34; // P2PKH change
    }
    let estimated_size = 10 + inputs_size + outputs_size;
    let rate = fee_rate.filter(|&r| r >= 0).unwrap_or(100);
    let fee = (estimated_size * rate + 999) / 1000;

    let change = total_input - contract_output_sats - fee;

    // C3: fail closed only when the inputs cannot cover the (non-change)
    // contract + data outputs — the tx would spend more than it takes in and
    // can never confirm. Do NOT reject merely because `change < 0`: an
    // exact-cover continuation (issue #116) keeps the full input value and adds
    // no funding, so `change == -fee` (negative) even though the zero-fee tx is
    // valid and the covenant accepts a no-change spend. `contract_output_sats`
    // already includes data outputs; the change output is still omitted below
    // whenever `change` is not positive.
    if total_input < contract_output_sats {
        return Err(format!(
            "buildCallTransaction: insufficient funds. Need {} sats, have {}",
            contract_output_sats + fee,
            total_input
        ));
    }

    // Sequence (issue #131): an all-0xffffffff input set makes nLockTime a
    // consensus no-op. When a non-zero locktime is set, default every input to
    // 0xfffffffe (non-final) so the locktime is actually enforced. Explicit
    // options.sequence always wins.
    let input_sequence = resolve_input_sequence(
        options.and_then(|o| o.locktime),
        options.and_then(|o| o.sequence),
    );
    let sequence_hex = to_little_endian_32(input_sequence);

    // Build raw transaction
    let mut tx = String::new();

    // Version (4 bytes LE)
    tx.push_str(&to_little_endian_32(options.and_then(|o| o.version).unwrap_or(1)));

    // Input count
    tx.push_str(&encode_varint(all_utxos.len() as u64));

    // Input 0: primary contract UTXO with unlocking script
    tx.push_str(&reverse_hex(&current_utxo.txid));
    tx.push_str(&to_little_endian_32(current_utxo.output_index));
    tx.push_str(&encode_varint(unlock_byte_len as u64));
    tx.push_str(unlocking_script);
    tx.push_str(&sequence_hex);

    // Additional contract inputs (with their own unlocking scripts)
    for ci in extra_contract_inputs {
        tx.push_str(&reverse_hex(&ci.utxo.txid));
        tx.push_str(&to_little_endian_32(ci.utxo.output_index));
        let ci_byte_len = ci.unlocking_script.len() / 2;
        tx.push_str(&encode_varint(ci_byte_len as u64));
        tx.push_str(&ci.unlocking_script);
        tx.push_str(&sequence_hex);
    }

    // P2PKH funding inputs (unsigned)
    for utxo in p2pkh_utxos {
        tx.push_str(&reverse_hex(&utxo.txid));
        tx.push_str(&to_little_endian_32(utxo.output_index));
        tx.push_str("00"); // empty scriptSig
        tx.push_str(&sequence_hex);
    }

    // Output count
    let mut num_outputs = (contract_outputs.len() + data_outputs.len()) as u64;
    if change > 0 && has_change_target {
        num_outputs += 1;
    }
    tx.push_str(&encode_varint(num_outputs));

    // Contract outputs
    for co in &contract_outputs {
        tx.push_str(&to_little_endian_64(co.satoshis));
        tx.push_str(&encode_varint((co.script.len() / 2) as u64));
        tx.push_str(&co.script);
    }

    // Data outputs (from this.addDataOutput in method body). Emitted after
    // state outputs and before change to match the continuation hash.
    for do_ in &data_outputs {
        tx.push_str(&to_little_endian_64(do_.satoshis));
        tx.push_str(&encode_varint((do_.script.len() / 2) as u64));
        tx.push_str(&do_.script);
    }

    // Change output
    if change > 0 && has_change_target {
        let actual_change_script = if let Some(cs) = change_script {
            cs.to_string()
        } else if let Some(addr) = change_address {
            try_build_p2pkh_script(addr)?
        } else {
            String::new()
        };
        check_change_script("buildCallTransaction", &actual_change_script)?;
        tx.push_str(&to_little_endian_64(change));
        tx.push_str(&encode_varint((actual_change_script.len() / 2) as u64));
        tx.push_str(&actual_change_script);
    }

    // Locktime: default `0` (legacy behavior); overridable via
    // `CallTxOptions.locktime`. Contracts asserting
    // `extractLocktime(preimage) >= deadline` (e.g. auction `close`/`claim`)
    // require this override; the previously hardcoded `0` caused NULLFAIL
    // on every terminal call with a non-zero deadline.
    let locktime_value = options.and_then(|o| o.locktime).unwrap_or(0);
    tx.push_str(&to_little_endian_32(locktime_value));

    let change_amount = if change > 0 { change } else { 0 };
    Ok((tx, all_utxos.len(), change_amount))
}

fn varint_byte_size(n: usize) -> i64 {
    if n < 0xfd { 1 }
    else if n <= 0xffff { 3 }
    else if n <= 0xffff_ffff { 5 }
    else { 9 }
}

/// Estimate the fee for a method call transaction.
///
/// Mirrors `estimateCallFee` in the TypeScript SDK: uses the actual
/// unlocking-script byte length (with correct varint prefix size) and the
/// actual locking-script byte length for the new contract output, plus
/// `num_funding_inputs` P2PKH funding inputs and a single P2PKH change
/// output. Fee rate is in sat/KB (`None` gives 100, i.e. 0.1 sat/byte; 0 is a
/// valid rate). A negative rate counts as 100, see `estimate_deploy_fee`.
pub fn estimate_call_fee(
    locking_script_byte_len: usize,
    unlocking_script_byte_len: usize,
    num_funding_inputs: usize,
    fee_rate: Option<i64>,
) -> i64 {
    const P2PKH_INPUT_SIZE: i64 = 148;
    const P2PKH_OUTPUT_SIZE: i64 = 34;
    const TX_OVERHEAD: i64 = 10;

    let rate = fee_rate.filter(|&r| r >= 0).unwrap_or(100);
    let contract_input_size = 32 + 4
        + varint_byte_size(unlocking_script_byte_len)
        + unlocking_script_byte_len as i64
        + 4;
    let funding_inputs_size = num_funding_inputs as i64 * P2PKH_INPUT_SIZE;
    let contract_output_size = 8
        + varint_byte_size(locking_script_byte_len)
        + locking_script_byte_len as i64;
    let change_output_size = P2PKH_OUTPUT_SIZE;
    let tx_size = TX_OVERHEAD
        + contract_input_size
        + funding_inputs_size
        + contract_output_size
        + change_output_size;
    (tx_size * rate + 999) / 1000
}

/// What a terminal call may always burn as fee (F-0071).
pub const TERMINAL_FEE_FLOOR_SATS: i64 = 50_000;
/// Above the floor, a terminal call may pay this many times the estimated fee (F-0071).
const TERMINAL_FEE_MULTIPLE: i64 = 10;

/// The highest fee a terminal call with `terminal_outputs` may pay without
/// `CallOptions::allow_high_fee` (F-0071). Identical in all seven SDKs:
///
///   max(50_000, 10 * ceil(tx_size_bytes * max(fee_rate, 100) / 1000))
///
/// The estimate is the one the builders use (size times sat/KB). A provider rate
/// below the 100 sat/KB default does not lower the bound, so a caller who pays
/// the default rate for a large script is never refused.
pub fn terminal_fee_bound(tx_size_bytes: usize, fee_rate: i64) -> i64 {
    let estimate = (tx_size_bytes as i64).saturating_mul(fee_rate.max(100)).saturating_add(999) / 1000;
    TERMINAL_FEE_FLOOR_SATS.max(estimate.saturating_mul(TERMINAL_FEE_MULTIPLE))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_utxo(satoshis: i64, index: u32) -> Utxo {
        Utxo {
            txid: "aabbccdd".repeat(8),
            output_index: index,
            satoshis,
            script: format!("76a914{}88ac", "00".repeat(20)),
        }
    }

    fn parse_tx_hex(hex: &str) -> ParsedTx {
        let mut offset = 0;

        fn read_bytes<'a>(hex: &'a str, offset: &mut usize, n: usize) -> &'a str {
            let start = *offset;
            *offset += n * 2;
            &hex[start..*offset]
        }

        fn read_u32_le(hex: &str, offset: &mut usize) -> u32 {
            let h = read_bytes(hex, offset, 4);
            let mut bytes = [0u8; 4];
            for i in 0..4 {
                bytes[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap();
            }
            u32::from_le_bytes(bytes)
        }

        fn read_u64_le(hex: &str, offset: &mut usize) -> u64 {
            let lo = read_u32_le(hex, offset) as u64;
            let hi = read_u32_le(hex, offset) as u64;
            lo | (hi << 32)
        }

        fn read_varint(hex: &str, offset: &mut usize) -> u64 {
            let first = u8::from_str_radix(read_bytes(hex, offset, 1), 16).unwrap();
            if first < 0xfd {
                first as u64
            } else if first == 0xfd {
                let h = read_bytes(hex, offset, 2);
                let lo = u8::from_str_radix(&h[0..2], 16).unwrap() as u64;
                let hi = u8::from_str_radix(&h[2..4], 16).unwrap() as u64;
                lo | (hi << 8)
            } else {
                panic!("unsupported varint");
            }
        }

        let version = read_u32_le(hex, &mut offset);
        let input_count = read_varint(hex, &mut offset) as usize;

        let mut inputs = Vec::new();
        for _ in 0..input_count {
            let prev_txid = read_bytes(hex, &mut offset, 32).to_string();
            let prev_index = read_u32_le(hex, &mut offset);
            let script_len = read_varint(hex, &mut offset) as usize;
            let script = read_bytes(hex, &mut offset, script_len).to_string();
            let sequence = read_u32_le(hex, &mut offset);
            inputs.push(ParsedInput {
                prev_txid,
                prev_index,
                script,
                sequence,
            });
        }

        let output_count = read_varint(hex, &mut offset) as usize;
        let mut outputs = Vec::new();
        for _ in 0..output_count {
            let satoshis = read_u64_le(hex, &mut offset) as i64;
            let script_len = read_varint(hex, &mut offset) as usize;
            let script = read_bytes(hex, &mut offset, script_len).to_string();
            outputs.push(ParsedOutput { satoshis, script });
        }

        let locktime = read_u32_le(hex, &mut offset);

        ParsedTx {
            version,
            input_count,
            inputs,
            output_count,
            outputs,
            locktime,
        }
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct ParsedTx {
        version: u32,
        input_count: usize,
        inputs: Vec<ParsedInput>,
        output_count: usize,
        outputs: Vec<ParsedOutput>,
        locktime: u32,
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct ParsedInput {
        prev_txid: String,
        prev_index: u32,
        script: String,
        sequence: u32,
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct ParsedOutput {
        satoshis: i64,
        script: String,
    }

    fn reverse_hex_helper(hex: &str) -> String {
        let pairs: Vec<&str> = (0..hex.len()).step_by(2).map(|i| &hex[i..i + 2]).collect();
        pairs.iter().rev().copied().collect()
    }

    #[test]
    fn version_1_locktime_0() {
        let utxo = make_utxo(100_000, 0);
        let (tx_hex, _, _) = build_call_transaction(&utxo, "51", None, None, None, None, None, None).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.locktime, 0);
    }

    #[test]
    fn locktime_override_appears_in_tx() {
        // Issue #40: a caller-supplied non-zero locktime must appear in the
        // built call tx's nLockTime field (contracts asserting
        // `extractLocktime(preimage) >= deadline`).
        let utxo = make_utxo(100_000, 0);
        let options = CallTxOptions {
            contract_outputs: None,
            additional_contract_inputs: None,
            data_outputs: None,
            locktime: Some(800_000),
            sequence: None,
            version: None,
        };
        let (tx_hex, _, _) = build_call_transaction_ext(
            &utxo, "51", None, None, None, None, None, None, Some(&options),
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.locktime, 800_000);
    }

    #[test]
    fn locktime_default_is_zero() {
        // Default (unset) must still write 0 — back-compatible.
        let utxo = make_utxo(100_000, 0);
        let options = CallTxOptions {
            contract_outputs: None,
            additional_contract_inputs: None,
            data_outputs: None,
            locktime: None,
            sequence: None,
            version: None,
        };
        let (tx_hex, _, _) = build_call_transaction_ext(
            &utxo, "51", None, None, None, None, None, None, Some(&options),
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.locktime, 0);
    }

    #[test]
    fn valid_hex_output() {
        let utxo = make_utxo(100_000, 0);
        let (tx_hex, _, _) = build_call_transaction(&utxo, "51", None, None, None, None, None, None).unwrap();
        assert!(!tx_hex.is_empty());
        assert!(tx_hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn embeds_unlocking_script_in_input_0() {
        let utxo = make_utxo(100_000, 0);
        let (tx_hex, _, _) = build_call_transaction(&utxo, "aabb", None, None, None, None, None, None).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.inputs[0].script, "aabb");
    }

    #[test]
    fn all_sequences_ffffffff() {
        let utxo = make_utxo(100_000, 0);
        let additional = vec![make_utxo(50_000, 1), make_utxo(30_000, 2)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "51", None, None, Some("changeaddr"), Some(&change_script), Some(&additional), None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        for input in &parsed.inputs {
            assert_eq!(input.sequence, 0xffff_ffff);
        }
    }

    #[test]
    fn nonzero_locktime_defaults_inputs_to_non_final_sequence() {
        // Issue #131: a non-zero locktime with no explicit sequence must set
        // every input to 0xfffffffe so consensus enforces nLockTime.
        let utxo = make_utxo(100_000, 0);
        let additional = vec![make_utxo(50_000, 1)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let options = CallTxOptions {
            contract_outputs: None,
            additional_contract_inputs: None,
            data_outputs: None,
            locktime: Some(800_000),
            sequence: None,
            version: None,
        };
        let (tx_hex, _, _) = build_call_transaction_ext(
            &utxo, "51", None, None, Some("changeaddr"), Some(&change_script),
            Some(&additional), None, Some(&options),
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert!(!parsed.inputs.is_empty());
        for input in &parsed.inputs {
            assert_eq!(input.sequence, 0xffff_fffe);
        }
        assert_eq!(parsed.locktime, 800_000);
    }

    #[test]
    fn explicit_sequence_overrides_locktime_default() {
        // Issue #131: an explicit sequence always wins, even with a locktime.
        let utxo = make_utxo(100_000, 0);
        let options = CallTxOptions {
            contract_outputs: None,
            additional_contract_inputs: None,
            data_outputs: None,
            locktime: Some(800_000),
            sequence: Some(0xdead_beef),
            version: None,
        };
        let (tx_hex, _, _) = build_call_transaction_ext(
            &utxo, "51", None, None, None, None, None, None, Some(&options),
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.inputs[0].sequence, 0xdead_beef);
    }

    #[test]
    fn resolve_input_sequence_matches_ts_defaults() {
        // No locktime -> final. Zero locktime -> final. Non-zero locktime ->
        // non-final. Explicit sequence always wins.
        assert_eq!(resolve_input_sequence(None, None), 0xffff_ffff);
        assert_eq!(resolve_input_sequence(Some(0), None), 0xffff_ffff);
        assert_eq!(resolve_input_sequence(Some(1), None), 0xffff_fffe);
        assert_eq!(resolve_input_sequence(Some(800_000), Some(7)), 7);
        assert_eq!(resolve_input_sequence(None, Some(7)), 7);
    }

    #[test]
    fn reversed_txid_in_wire_format() {
        let utxo = make_utxo(100_000, 0);
        let (tx_hex, _, _) = build_call_transaction(&utxo, "51", None, None, None, None, None, None).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.inputs[0].prev_txid, reverse_hex_helper(&utxo.txid));
    }

    #[test]
    fn single_input_no_additional() {
        let utxo = make_utxo(100_000, 0);
        let (tx_hex, input_count, _) = build_call_transaction(&utxo, "51", None, None, None, None, None, None).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(input_count, 1);
        assert_eq!(parsed.input_count, 1);
    }

    #[test]
    fn additional_utxos_have_empty_scriptsig() {
        let utxo = make_utxo(100_000, 0);
        let additional = vec![make_utxo(50_000, 1), make_utxo(30_000, 2)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, input_count, _) = build_call_transaction(
            &utxo, "51", None, None, Some("changeaddr"), Some(&change_script), Some(&additional), None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(input_count, 3);
        assert_eq!(parsed.inputs[0].script, "51");
        assert_eq!(parsed.inputs[1].script, "");
        assert_eq!(parsed.inputs[2].script, "");
    }

    #[test]
    fn correct_output_index_reference() {
        let utxo = make_utxo(100_000, 3);
        let (tx_hex, _, _) = build_call_transaction(&utxo, "51", None, None, None, None, None, None).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.inputs[0].prev_index, 3);
    }

    #[test]
    fn stateful_output_with_new_locking_script() {
        let utxo = make_utxo(100_000, 0);
        let new_ls = format!("76a914{}88ac", "dd".repeat(20));
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "51", Some(&new_ls), Some(50_000), Some("changeaddr"), Some(&change_script), None, None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.outputs[0].script, new_ls);
        assert_eq!(parsed.outputs[0].satoshis, 50_000);
    }

    #[test]
    fn defaults_to_current_utxo_satoshis() {
        // new_satoshis = None => the contract output defaults to the current
        // UTXO's satoshis (75_000). A funding input covers the fee so the tx is
        // actually payable (spending the whole 75_000 into the output with no
        // headroom would now be rejected as underfunded -- see the C3 guard).
        let utxo = make_utxo(75_000, 0);
        let funding = vec![make_utxo(1_000, 1)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "00", Some("51"), None, Some("changeaddr"), Some(&change_script), Some(&funding), None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.outputs[0].satoshis, 75_000);
    }

    #[test]
    fn change_calculation() {
        let utxo = make_utxo(100_000, 0);
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "00", Some("51"), Some(50_000), Some("changeaddr"), Some(&change_script), None, None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        // txSize: input0(32+4+1+1+4=42) + contractOut(8+1+1=10) + changeOut(34) + overhead(10) = 96
        // Fee: ceil(96 * 100 / 1000) = 10
        // Change = 100000 - 50000 - 10 = 49990
        assert_eq!(parsed.output_count, 2);
        assert_eq!(parsed.outputs[0].satoshis, 50_000);
        assert_eq!(parsed.outputs[1].satoshis, 49_990);
        assert_eq!(parsed.outputs[1].script, change_script);
    }

    #[test]
    fn omits_change_when_zero() {
        // txSize: input0(42) + contractOut(10) + changeOut(34) + overhead(10) = 96
        // Fee: ceil(96 * 100 / 1000) = 10
        let utxo = make_utxo(50_010, 0);
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "00", Some("51"), Some(50_000), Some("changeaddr"), Some(&change_script), None, None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.output_count, 1);
        assert_eq!(parsed.outputs[0].satoshis, 50_000);
    }

    #[test]
    fn underfunded_call_must_return_err() {
        // C3: input 49_990 with a 50_000-sat contract output => change strictly
        // negative (there isn't even enough to cover the output, let alone fee).
        // The builder used to silently clamp and return a tx whose outputs
        // (50_000) exceed its inputs (49_990) -- an unspendable tx that a covenant
        // rejects on broadcast (stranded funds). It must now fail closed.
        let utxo = make_utxo(49_990, 0);
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let result = build_call_transaction(
            &utxo, "00", Some("51"), Some(50_000), Some("changeaddr"), Some(&change_script), None, None,
        );
        assert!(result.is_err(), "underfunded call must return Err, got Ok");
        let msg = result.unwrap_err();
        assert!(
            msg.contains("insufficient funds"),
            "error should report insufficient funds, got: {msg}"
        );
    }

    #[test]
    fn stateless_change_only() {
        let utxo = make_utxo(100_000, 0);
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "51", None, None, Some("changeaddr"), Some(&change_script), None, None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        // txSize: input0(42) + changeOut(34) + overhead(10) = 86
        // Fee: ceil(86 * 100 / 1000) = 9
        // Change: 100000 - 0 - 9 = 99991
        assert_eq!(parsed.output_count, 1);
        assert_eq!(parsed.outputs[0].script, change_script);
        assert_eq!(parsed.outputs[0].satoshis, 99_991);
    }

    #[test]
    fn stateless_no_outputs_when_change_zero() {
        // txSize: input0(42) + changeOut(34) + overhead(10) = 86
        // Fee: ceil(86 * 100 / 1000) = 9
        let utxo = make_utxo(9, 0);
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "51", None, None, Some("changeaddr"), Some(&change_script), None, None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.output_count, 0);
    }

    #[test]
    fn estimate_call_fee_matches_hand_calculation() {
        // locking_script=1 byte, unlocking_script=1 byte, 0 funding inputs, default rate.
        //   input0 = 32 + 4 + 1 (varint) + 1 + 4 = 42
        //   funding = 0
        //   contract output = 8 + 1 + 1 = 10
        //   change output = 34
        //   tx overhead = 10
        //   total = 96, fee = ceil(96 * 100 / 1000) = 10
        assert_eq!(estimate_call_fee(1, 1, 0, None), 10);
    }

    #[test]
    fn estimate_call_fee_honors_mock_provider_rate() {
        // Pull the fee rate from a MockProvider and feed it to estimate_call_fee.
        // Confirms the function plugs into the same provider.get_fee_rate() flow
        // the higher-level build-call path uses.
        use crate::sdk::provider::{MockProvider, Provider};

        let mut mp = MockProvider::new("testnet");
        mp.set_fee_rate(500); // 500 sat/KB
        let rate = mp.get_fee_rate().expect("mock provider has a fee rate");

        // Same shape as above but with a larger locking script (25-byte P2PKH).
        //   input0 = 32 + 4 + 1 + 1 + 4 = 42
        //   contract output = 8 + 1 + 25 = 34
        //   change output = 34
        //   tx overhead = 10
        //   total = 120, fee = ceil(120 * 500 / 1000) = 60
        let fee = estimate_call_fee(25, 1, 0, Some(rate));
        assert_eq!(fee, 60);
    }

    #[test]
    fn estimate_call_fee_funding_inputs_grow_fee() {
        let base = estimate_call_fee(1, 1, 0, None);
        let with_funding = estimate_call_fee(1, 1, 2, None);
        // 2 extra P2PKH inputs add 2 * 148 = 296 bytes; at 100 sat/KB that's
        // ceil(296 * 100 / 1000) ≈ 30 extra sats. Check direction + bound.
        assert!(with_funding > base);
        assert!(with_funding - base >= 29 && with_funding - base <= 31);
    }

    #[test]
    fn estimate_call_fee_defaults_to_100_sat_per_kb() {
        let with_default = estimate_call_fee(1, 1, 0, None);
        let with_explicit = estimate_call_fee(1, 1, 0, Some(100));
        assert_eq!(with_default, with_explicit);
        assert_eq!(estimate_call_fee(1, 1, 0, Some(0)), 0);
        // A negative rate falls back to 100; the builders refuse it.
        assert_eq!(estimate_call_fee(1, 1, 0, Some(-1)), with_default);
    }

    #[test]
    fn accumulates_additional_utxos() {
        let utxo = make_utxo(50_000, 0);
        let additional = vec![make_utxo(30_000, 1)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _, _) = build_call_transaction(
            &utxo, "00", Some("51"), Some(40_000), Some("changeaddr"), Some(&change_script), Some(&additional), None,
        ).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        // txSize: input0(42) + additional(148) + contractOut(10) + changeOut(34) + overhead(10) = 244
        // Fee: ceil(244 * 100 / 1000) = 25
        // Total input: 80000, Change: 80000 - 40000 - 25 = 39975
        assert_eq!(parsed.output_count, 2);
        assert_eq!(parsed.outputs[0].satoshis, 40_000);
        assert_eq!(parsed.outputs[1].satoshis, 39_975);
    }
}
