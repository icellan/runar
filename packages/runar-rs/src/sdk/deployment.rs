//! Transaction construction for contract deployment.

use super::script_utils::is_hex_bytes;
use super::types::Utxo;

/// Estimated size of a P2PKH input (prevTxid + index + sig + pubkey + seq).
const P2PKH_INPUT_SIZE: i64 = 148;
/// Estimated size of a P2PKH output (satoshis + varint + 25-byte script).
const P2PKH_OUTPUT_SIZE: i64 = 34;
/// Transaction overhead: version(4) + input varint(1) + output varint(1) + locktime(4).
const TX_OVERHEAD: i64 = 10;

/// Build a raw transaction that creates an output with the given locking
/// script. The transaction consumes the provided UTXOs, places the contract
/// output first, and sends any remaining value (minus fees) to a change
/// address.
///
/// Returns the unsigned transaction hex and the number of inputs, or an
/// `Err` describing why the transaction could not be built.
///
/// R-043: insufficient funding is a predictable runtime condition, not a
/// programming error — a library crate must not abort its caller's process
/// over it. The error string matches the Go tier's
/// `BuildDeployTransaction` verbatim so the two SDKs report the same
/// condition the same way.
///
/// F-0613: so are an empty UTXO list, a negative fee rate, a script
/// or txid that is not hex, and an empty `change_script` (an output with an
/// empty locking script can be spent by anyone). `_change_address` is not used.
pub fn build_deploy_transaction(
    locking_script: &str,
    utxos: &[Utxo],
    satoshis: i64,
    _change_address: &str,
    change_script: &str,
    fee_rate: Option<i64>,
) -> Result<(String, usize), String> {
    if utxos.is_empty() {
        return Err("buildDeployTransaction: no UTXOs provided".to_string());
    }
    check_fee_rate("buildDeployTransaction", fee_rate)?;
    if !is_hex_bytes(locking_script) {
        return Err("buildDeployTransaction: the locking script is not an even-length hex string".to_string());
    }
    check_change_script("buildDeployTransaction", change_script)?;
    if let Some(u) = utxos.iter().find(|u| u.txid.len() != 64 || !is_hex_bytes(&u.txid)) {
        return Err(format!("buildDeployTransaction: UTXO txid {:?} is not 64 hex characters", u.txid));
    }

    let total_input: i64 = utxos.iter().map(|u| u.satoshis).sum();
    let fee = estimate_deploy_fee(utxos.len(), locking_script.len() / 2, fee_rate, 0, 0);
    let change = total_input - satoshis - fee;

    if change < 0 {
        return Err(format!(
            "buildDeployTransaction: insufficient funds. Need {} sats, have {}",
            satoshis + fee,
            total_input
        ));
    }

    let mut tx = String::new();

    // Version (4 bytes LE)
    tx.push_str(&to_little_endian_32(1));

    // Input count (varint)
    tx.push_str(&encode_varint(utxos.len() as u64));

    // Inputs (unsigned -- scriptSig is empty)
    for utxo in utxos {
        // Previous txid (32 bytes, reversed)
        tx.push_str(&reverse_hex(&utxo.txid));
        // Previous output index (4 bytes LE)
        tx.push_str(&to_little_endian_32(utxo.output_index));
        // ScriptSig length + script (empty for unsigned)
        tx.push_str("00");
        // Sequence (4 bytes LE) -- 0xffffffff
        tx.push_str("ffffffff");
    }

    // Output count
    let has_change = change > 0;
    let output_count = if has_change { 2u64 } else { 1u64 };
    tx.push_str(&encode_varint(output_count));

    // Output 0: contract locking script
    tx.push_str(&to_little_endian_64(satoshis));
    tx.push_str(&encode_varint((locking_script.len() / 2) as u64));
    tx.push_str(locking_script);

    // Output 1: change (if any)
    if has_change {
        tx.push_str(&to_little_endian_64(change));
        tx.push_str(&encode_varint((change_script.len() / 2) as u64));
        tx.push_str(change_script);
    }

    // Locktime (4 bytes LE)
    tx.push_str(&to_little_endian_32(0));

    Ok((tx, utxos.len()))
}

/// F-0613: `Err` for a negative fee rate; 0 is a valid rate. The fee estimators
/// return a plain number and would replace a negative rate with the default.
pub(crate) fn check_fee_rate(who: &str, fee_rate: Option<i64>) -> Result<(), String> {
    match fee_rate {
        Some(r) if r < 0 => Err(format!("{}: invalid fee rate {}: expected a non-negative number of sats/KB", who, r)),
        _ => Ok(()),
    }
}

/// F-0613: `Err` for a change script that is empty (anyone can spend it) or not hex.
pub(crate) fn check_change_script(who: &str, script: &str) -> Result<(), String> {
    if script.is_empty() || !is_hex_bytes(script) {
        return Err(format!("{}: the change script must be a non-empty, even-length hex string, got {:?}", who, script));
    }
    Ok(())
}

/// Estimate the fee for a deploy transaction given the number of P2PKH
/// inputs and the contract locking script byte length. Fee rate is in
/// satoshis per KB (`None` gives 100, i.e. 0.1 sat/byte; 0 is a valid rate).
/// A negative rate counts as 100 here: this function returns a plain number,
/// and the transaction builders refuse the rate. Includes a P2PKH change
/// output.
///
/// `extra_input_bytes` (finding C2) is the serialized byte size of any
/// NON-P2PKH inputs this fee must also cover (e.g. a contract/covenant input
/// being spent in the same tx). `extra_output_bytes` (finding C15) is the
/// serialized framing (8 + varint + scriptLen) of every output BEYOND the
/// single `locking_script_byte_len` one — additional multi-outputs, raw
/// outputs (finding G1), and data outputs. Both default to 0 at the deploy
/// call sites, leaving pure-deploy / funding-only selection byte-for-byte
/// unchanged; `prepare_call` passes the real values so funding coin-selection
/// sizes the fee against the contract-input unlock bytes (tens of KB for a
/// MERGE that embeds both parent txs) and every output instead of ignoring
/// them (which under-provisioned funding and, after finding C3, then failed
/// the call closed).
pub fn estimate_deploy_fee(
    num_inputs: usize,
    locking_script_byte_len: usize,
    fee_rate: Option<i64>,
    extra_input_bytes: i64,
    extra_output_bytes: i64,
) -> i64 {
    let rate = fee_rate.filter(|&r| r >= 0).unwrap_or(100);
    let inputs_size = num_inputs as i64 * P2PKH_INPUT_SIZE + extra_input_bytes;
    let contract_output_size =
        8 + varint_byte_size(locking_script_byte_len) + locking_script_byte_len as i64;
    let change_output_size = P2PKH_OUTPUT_SIZE;
    let tx_size =
        TX_OVERHEAD + inputs_size + contract_output_size + extra_output_bytes + change_output_size;
    (tx_size * rate + 999) / 1000
}

/// Select the minimum set of UTXOs needed to fund a deployment, using a
/// largest-first strategy. Returns the selected subset.
///
/// `extra_input_bytes` (C2) / `extra_output_bytes` (C15) are forwarded to
/// `estimate_deploy_fee` so the fee — and therefore how much funding gets
/// selected — is not under-provisioned on the call path (the contract/covenant
/// input and any extra outputs the deploy estimator is blind to). Deploy call
/// sites pass 0/0.
pub fn select_utxos(
    utxos: &[Utxo],
    target_satoshis: i64,
    locking_script_byte_len: usize,
    fee_rate: Option<i64>,
    extra_input_bytes: i64,
    extra_output_bytes: i64,
) -> Vec<Utxo> {
    let mut sorted: Vec<Utxo> = utxos.to_vec();
    sorted.sort_by(|a, b| b.satoshis.cmp(&a.satoshis));

    let mut selected = Vec::new();
    let mut total: i64 = 0;

    for utxo in sorted {
        selected.push(utxo);
        total += selected.last().unwrap().satoshis;

        let fee = estimate_deploy_fee(
            selected.len(),
            locking_script_byte_len,
            fee_rate,
            extra_input_bytes,
            extra_output_bytes,
        );
        if total >= target_satoshis + fee {
            return selected;
        }
    }

    // Return all UTXOs; build_deploy_transaction reports an Err if still insufficient
    selected
}

// ---------------------------------------------------------------------------
// Bitcoin wire format helpers
// ---------------------------------------------------------------------------

pub(crate) fn to_little_endian_32(n: u32) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        n & 0xff,
        (n >> 8) & 0xff,
        (n >> 16) & 0xff,
        (n >> 24) & 0xff,
    )
}

pub(crate) fn to_little_endian_64(n: i64) -> String {
    let lo = (n as u64) & 0xffff_ffff;
    let hi = ((n as u64) >> 32) & 0xffff_ffff;
    format!("{}{}", to_little_endian_32(lo as u32), to_little_endian_32(hi as u32))
}

fn to_little_endian_16(n: u16) -> String {
    format!("{:02x}{:02x}", n & 0xff, (n >> 8) & 0xff)
}

pub(crate) fn encode_varint(n: u64) -> String {
    if n < 0xfd {
        format!("{:02x}", n)
    } else if n <= 0xffff {
        format!("fd{}", to_little_endian_16(n as u16))
    } else if n <= 0xffff_ffff {
        format!("fe{}", to_little_endian_32(n as u32))
    } else {
        format!("ff{}", to_little_endian_64(n as i64))
    }
}

pub(crate) fn reverse_hex(hex: &str) -> String {
    let pairs: Vec<&str> = (0..hex.len())
        .step_by(2)
        .map(|i| &hex[i..i + 2])
        .collect();
    pairs.iter().rev().copied().collect()
}

fn varint_byte_size(n: usize) -> i64 {
    if n < 0xfd { 1 }
    else if n <= 0xffff { 3 }
    else if n <= 0xffff_ffff { 5 }
    else { 9 }
}

/// Build a P2PKH locking script from an address, pubkey hash, or public key.
///
/// Delegates to [`super::script_utils::build_p2pkh_script`] so the change-address
/// path accepts exactly the same inputs (40-char hash, 66/130-char pubkey,
/// checksum- and version-checked Base58Check address).
///
/// F-297: must be `pub`, not `pub(crate)` — the generated typed-wrapper
/// template (`codegen.rs::RUST_TEMPLATE`) emits
/// `use runar::sdk::deployment::build_p2pkh_script_from_address;` for every
/// contract with a terminal method, which is resolved from OUTSIDE this
/// crate (the generated wrapper lives in the consuming application). A
/// `pub(crate)` visibility compiled fine inside `runar-lang`'s own test
/// suite (which never built the generated wrapper as an external crate) but
/// made every such wrapper fail with E0603 "private function" the moment
/// anything actually tried to compile it — exactly the class of bug
/// `conformance/sdk-codegen/` exists to catch. The function it delegates to,
/// `script_utils::build_p2pkh_script`, is already `pub`, so this only
/// widens visibility of a thin wrapper around an already-public primitive.
pub fn build_p2pkh_script_from_address(address: &str) -> String {
    super::script_utils::build_p2pkh_script(address)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // F-043: the change-address path must accept exactly what
    // script_utils::build_p2pkh_script accepts (a 66-char pubkey was decoded as
    // Base58 and panicked on '0'), and must refuse a P2SH address instead of
    // wrapping its script hash in a P2PKH script.
    // PROVES: pubkey + address forms of G agree; P2SH panics.
    // DOES NOT PROVE: anything about curve-point validity.
    #[test]
    fn build_p2pkh_script_from_address_f043_matches_build_p2pkh_script() {
        let want = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac";
        assert_eq!(
            build_p2pkh_script_from_address("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
            want
        );
        assert_eq!(build_p2pkh_script_from_address("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"), want);
    }

    #[test]
    #[should_panic(expected = "version byte")]
    fn build_p2pkh_script_from_address_f043_rejects_p2sh() {
        build_p2pkh_script_from_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy");
    }

    fn make_utxo(satoshis: i64, index: u32) -> Utxo {
        Utxo {
            txid: "aabbccdd".repeat(8),
            output_index: index,
            satoshis,
            script: format!("76a914{}88ac", "00".repeat(20)),
        }
    }

    /// Parse a raw transaction hex into its structural components.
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

    #[test]
    fn produces_nonempty_hex() {
        let locking_script = format!("76a914{}88ac", "00".repeat(20));
        let utxos = vec![make_utxo(100_000, 0)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, input_count) =
            build_deploy_transaction(&locking_script, &utxos, 50_000, "addr", &change_script, None)
                .unwrap();

        assert!(!tx_hex.is_empty());
        assert_eq!(input_count, 1);
        assert!(tx_hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn correct_structure() {
        let locking_script = "51";
        let utxos = vec![make_utxo(100_000, 0)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, _) =
            build_deploy_transaction(locking_script, &utxos, 50_000, "addr", &change_script, None)
                .unwrap();

        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.input_count, 1);
        assert_eq!(parsed.inputs[0].script, "");
        assert_eq!(parsed.inputs[0].sequence, 0xffff_ffff);
        assert_eq!(parsed.output_count, 2);
        assert_eq!(parsed.outputs[0].script, locking_script);
        assert_eq!(parsed.outputs[1].script, change_script);
        assert_eq!(parsed.locktime, 0);
    }

    #[test]
    fn handles_multiple_utxos() {
        let utxos = vec![make_utxo(30_000, 0), make_utxo(40_000, 1), make_utxo(50_000, 2)];
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let (tx_hex, input_count) =
            build_deploy_transaction("51", &utxos, 50_000, "addr", &change_script, None).unwrap();

        assert_eq!(input_count, 3);
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.input_count, 3);
    }

    /// F-0613: an `Err` value, not a panic. This test previously asserted
    /// `#[should_panic(expected = "no UTXOs provided")]`.
    #[test]
    fn no_utxos_returns_err() {
        let err = build_deploy_transaction("51", &[], 50_000, "addr", "51", None)
            .expect_err("no UTXOs must be an Err, not a panic");
        assert_eq!(err, "buildDeployTransaction: no UTXOs provided");
    }

    /// R-043: insufficient funds is an `Err` VALUE carrying both amounts, not
    /// a panic. This test previously asserted
    /// `#[should_panic(expected = "insufficient funds")]`.
    #[test]
    fn insufficient_funds_returns_err() {
        let utxos = vec![make_utxo(100, 0)];
        let err = build_deploy_transaction("51", &utxos, 50_000, "addr", "51", None)
            .expect_err("insufficient funds must be an Err, not a panic");
        // Need = 50_000 + fee(21) = 50_021; have = the single 100-sat UTXO.
        assert_eq!(
            err,
            "buildDeployTransaction: insufficient funds. Need 50021 sats, have 100",
        );
    }

    /// R-043: an insufficient-funds rejection leaves the caller running, so a
    /// subsequent well-funded build on the same code path still succeeds.
    #[test]
    fn caller_survives_insufficient_funds_and_can_retry() {
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let poor = vec![make_utxo(100, 0)];
        assert!(
            build_deploy_transaction("51", &poor, 50_000, "addr", &change_script, None).is_err()
        );

        // ...and execution continues here.
        let rich = vec![make_utxo(100_000, 0)];
        let (tx_hex, input_count) =
            build_deploy_transaction("51", &rich, 50_000, "addr", &change_script, None).unwrap();
        assert_eq!(input_count, 1);
        assert!(!tx_hex.is_empty());
    }

    /// R-043 control: the well-funded path must produce the SAME bytes it did
    /// before the panic-to-Err change. This hex was captured from the
    /// pre-change implementation.
    #[test]
    fn sufficient_funds_tx_bytes_unchanged() {
        let change_script = format!("76a914{}88ac", "ff".repeat(20));
        let utxos = vec![make_utxo(100_000, 0), make_utxo(40_000, 1)];
        let (tx_hex, input_count) =
            build_deploy_transaction("52", &utxos, 50_000, "addr", &change_script, Some(250))
                .unwrap();
        assert_eq!(input_count, 2);
        assert_eq!(
            tx_hex,
            "0100000002ddccbbaaddccbbaaddccbbaaddccbbaaddccbbaaddccbbaaddccbbaaddccbbaa0000000000ffffffffddccbbaaddccbbaaddccbbaaddccbbaaddccbbaaddccbbaaddccbbaaddccbbaa0100000000ffffffff0250c30000000000000152385f0100000000001976a914ffffffffffffffffffffffffffffffffffffffff88ac00000000"
        );
    }

    #[test]
    fn single_output_when_change_zero() {
        // txSize: TX_OVERHEAD(10) + 1 * P2PKH(148) + contract output(8 + 1 + 1) + change(34) = 202
        // Fee: ceil(202 * 100 / 1000) = 21
        let utxos = vec![make_utxo(50_021, 0)];
        let (tx_hex, _) =
            build_deploy_transaction("51", &utxos, 50_000, "addr", "51", None).unwrap();
        let parsed = parse_tx_hex(&tx_hex);
        assert_eq!(parsed.output_count, 1);
    }

    #[test]
    fn select_utxos_picks_largest_first() {
        let utxos = vec![
            make_utxo(1_000, 0),
            make_utxo(50_000, 1),
            make_utxo(200_000, 2),
        ];
        let selected = select_utxos(&utxos, 50_000, 1, None, 0, 0);
        // Should pick the 200_000 UTXO first (largest), which is enough alone
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].satoshis, 200_000);
    }

    #[test]
    fn select_utxos_picks_multiple_if_needed() {
        let utxos = vec![
            make_utxo(30_000, 0),
            make_utxo(20_000, 1),
            make_utxo(10_000, 2),
        ];
        let selected = select_utxos(&utxos, 50_000, 1, None, 0, 0);
        // 30_000 alone not enough; 30_000 + 20_000 = 50_000, need fee too; may need all 3
        assert!(selected.len() >= 2);
    }

    // Findings C2 / C15 — call funding selection must size the contract/covenant
    // INPUT's unlock bytes (C2) and ALL outputs (C15), not just N P2PKH inputs +
    // one continuation output. `estimate_deploy_fee` / `select_utxos` gained
    // trailing `extra_input_bytes` (C2) and `extra_output_bytes` (C15) params so a
    // MERGE / multi-output / large-data-output call does not stop one UTXO short —
    // which, after finding C3, would then be rejected as underfunded rather than
    // silently stranding funds. Deploy passes 0/0 → byte-for-byte unchanged.
    #[test]
    fn estimate_deploy_fee_adds_extra_output_bytes() {
        let base = estimate_deploy_fee(1, 100, Some(1000), 0, 0); // 1000 sat/KB, no extra
        let with_out = estimate_deploy_fee(1, 100, Some(1000), 0, 5000); // +5000 output bytes
        assert!(with_out > base);
        // 5000 extra bytes at 1000 sat/KB == 5000 sats more.
        assert_eq!(with_out - base, 5000);
    }

    #[test]
    fn estimate_deploy_fee_adds_extra_input_bytes() {
        let base = estimate_deploy_fee(1, 100, Some(1000), 0, 0);
        let with_in = estimate_deploy_fee(1, 100, Some(1000), 3000, 0); // +3000 input bytes
        assert!(with_in > base);
        assert_eq!(with_in - base, 3000);
    }

    #[test]
    fn select_utxos_picks_more_when_extra_output_bytes_tip_the_edge() {
        let utxos = vec![make_utxo(10_000, 0), make_utxo(10_000, 1)];
        // Target 9_000 at 1000 sat/KB. With no extra output bytes a single 10_000
        // coin covers 9_000 + a ~226-sat fee → 1 coin. Adding 2_000 output bytes
        // (2_000 sats of fee) pushes the requirement past 10_000 → 2 coins needed.
        let few = select_utxos(&utxos, 9_000, 25, Some(1000), 0, 0);
        let more = select_utxos(&utxos, 9_000, 25, Some(1000), 0, 2_000);
        assert_eq!(few.len(), 1);
        assert_eq!(more.len(), 2);
    }
}
