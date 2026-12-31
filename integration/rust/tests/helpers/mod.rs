#[allow(dead_code)]
pub mod crypto;

use runar_lang::sdk::{
    extract_state_from_script, DeployOptions, ExternalSigner, LocalSigner, Provider, RPCProvider,
    RunarArtifact, RunarContract, SdkValue, Signer, TransactionData, Utxo,
};
use std::collections::HashMap;
use bsv::transaction::Transaction as BsvTransaction;
use sha2::{Digest, Sha256};
use ripemd::Ripemd160;
use k256::ecdsa::SigningKey;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// Wrapper around `RPCProvider` that prints the raw tx size in bytes on
/// every broadcast. The SDK is left untouched; this wrapper lives only in
/// the integration suite to give CI logs a uniform per-broadcast tx-size
/// line. Implements `Provider` by delegating to the inner provider for
/// every method.
pub struct LoggingRPCProvider {
    inner: RPCProvider,
    /// Number of transactions handed to the node. Negative tests assert on
    /// the DELTA around the attacking call: an error with no new attempt is
    /// an SDK-side failure, not a consensus rejection.
    pub broadcast_attempts: usize,
    /// What each of those broadcasts came to, in order (one entry per
    /// attempt). `assert_node_rejected` reads the entries a call added.
    pub broadcast_log: Vec<BroadcastOutcome>,
}

impl LoggingRPCProvider {
    pub fn new(inner: RPCProvider) -> Self {
        Self { inner, broadcast_attempts: 0, broadcast_log: Vec::new() }
    }

    /// Snapshot to take immediately before the attacking call.
    pub fn rejection_probe(&self) -> RejectionProbe {
        RejectionProbe { attempts: self.broadcast_attempts }
    }
}

// ---------------------------------------------------------------------------
// Negative tests: proving the NODE rejected the spend
// ---------------------------------------------------------------------------

/// The reason SV Node gives for a spend whose unlocking script fails (a false
/// assert, a failed checkSig, a script error such as OP_SPLIT out of range).
pub const SCRIPT_VERIFY_FAILED: &str = "mandatory-script-verify-flag-failed";

/// The outcome of one `Provider::broadcast` through `RPCProvider`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BroadcastOutcome {
    /// sendrawtransaction returned a txid and the confirming mine succeeded.
    Accepted,
    /// sendrawtransaction ACCEPTED the tx, then the auto-mine failed
    /// (GK-BUG-004). An error, but not a rejection: the node took the spend.
    AcceptedMineFailed(String),
    /// The node refused the tx at sendrawtransaction; the node's own message.
    NodeRejected(String),
    /// Anything else (encoding, transport). The node never ruled on it.
    Other(String),
}

/// Classify `RPCProvider::broadcast`'s result by the messages it produces:
/// `RPC sendrawtransaction: <node message>` when the node refuses the tx,
/// `broadcast succeeded (txid X) but auto-mine failed: ...` when it accepted
/// it and the confirming block did not come.
pub fn classify_broadcast(result: &Result<String, String>) -> BroadcastOutcome {
    match result {
        Ok(_) => BroadcastOutcome::Accepted,
        Err(e) if e.starts_with("broadcast succeeded") => BroadcastOutcome::AcceptedMineFailed(e.clone()),
        Err(e) => match e.strip_prefix("RPC sendrawtransaction: ") {
            Some(msg) => BroadcastOutcome::NodeRejected(msg.to_string()),
            None => BroadcastOutcome::Other(e.clone()),
        },
    }
}

/// `LoggingRPCProvider` state sampled before the attacking call.
#[derive(Debug, Clone, Copy)]
pub struct RejectionProbe {
    attempts: usize,
}

/// The pure check behind `assert_node_rejected`. `added` is what the call
/// under test broadcast; `call_err` its error. Ok(()) only when:
///  1. the call broadcast at least once (an error with no broadcast is an
///     SDK-side refusal, not consensus),
///  2. none of those broadcasts was ACCEPTED by the node -- including an
///     accepted tx whose confirming mine then failed, which since GK-BUG-004
///     is an error too and used to satisfy a bare `is_err()`,
///  3. the last one was refused by the node at sendrawtransaction, with a
///     message containing `reason`.
pub fn check_node_rejected(added: &[BroadcastOutcome], call_err: &str, reason: &str) -> Result<(), String> {
    if added.is_empty() {
        return Err(format!(
            "the call never handed a transaction to the node, so this error is an SDK-side \
             failure, not a consensus rejection: {call_err}"
        ));
    }
    if let Some(accepted) = added.iter().find(|o| {
        matches!(o, BroadcastOutcome::Accepted | BroadcastOutcome::AcceptedMineFailed(_))
    }) {
        return Err(format!("the node ACCEPTED a transaction from this call ({accepted:?}); call error: {call_err}"));
    }
    match added.last() {
        Some(BroadcastOutcome::NodeRejected(msg)) if msg.contains(reason) => Ok(()),
        Some(BroadcastOutcome::NodeRejected(msg)) => Err(format!(
            "the node rejected the spend, but for the wrong reason: expected `{reason}`, got `{msg}`"
        )),
        other => Err(format!(
            "the node never ruled on the spend (last broadcast: {other:?}); call error: {call_err}"
        )),
    }
}

/// Assert that `result` -- the attacking call -- was refused BY THE NODE with
/// `reason`. Take `probe` with `provider.rejection_probe()` immediately before
/// the call. Returns the call's error text.
pub fn assert_node_rejected<T>(
    provider: &LoggingRPCProvider,
    probe: RejectionProbe,
    result: Result<T, String>,
    reason: &str,
) -> String {
    let err = match result {
        Ok(_) => panic!(
            "the spend was ACCEPTED, so nothing was rejected (broadcasts {} -> {})",
            probe.attempts, provider.broadcast_attempts
        ),
        Err(e) => e,
    };
    if let Err(why) = check_node_rejected(&provider.broadcast_log[probe.attempts..], &err, reason) {
        panic!("not a node rejection: {why}");
    }
    err
}

/// Pair a negative with an accepted control that differs in ONE input (F-0259).
///
/// `spend(provider, value)` builds and broadcasts the spend from the one input
/// under test: the node must refuse `bad` and must then accept `good`.
///
/// The node reports every failing guard with the same text, so
/// `assert_node_rejected` alone passes when the spend is refused for a reason
/// the test never meant (a malformed unlock, a second guard). The accepted
/// control rules out everything the two spends share. It cannot rule out two
/// guards that read the SAME input, so choose a `bad` value that violates only
/// the guard named by the test.
pub fn assert_only_change_rejected<V, T>(
    provider: &mut LoggingRPCProvider,
    bad: V,
    good: V,
    mut spend: impl FnMut(&mut LoggingRPCProvider, V) -> Result<T, String>,
) {
    assert_only_change_rejected_deployed(provider, bad, good, |_, v| v, |provider, v| spend(provider, v))
}

/// [`assert_only_change_rejected`] for an input fixed at deploy time.
/// `deploy(provider, value)` runs before the node is asked to refuse anything;
/// `spend` receives what it returns.
pub fn assert_only_change_rejected_deployed<V, D, T>(
    provider: &mut LoggingRPCProvider,
    bad: V,
    good: V,
    mut deploy: impl FnMut(&mut LoggingRPCProvider, V) -> D,
    mut spend: impl FnMut(&mut LoggingRPCProvider, D) -> Result<T, String>,
) {
    let deployed = deploy(provider, bad);
    let probe = provider.rejection_probe();
    let result = spend(provider, deployed);
    assert_node_rejected(provider, probe, result, SCRIPT_VERIFY_FAILED);

    let deployed = deploy(provider, good);
    let probe = provider.rejection_probe();
    let result = spend(provider, deployed).map(|_| ());
    if let Err(why) = check_control_accepted(&provider.broadcast_log[probe.attempts..], result) {
        panic!("{why}");
    }
}

/// The pure check behind the control half of `assert_only_change_rejected`.
pub fn check_control_accepted(added: &[BroadcastOutcome], result: Result<(), String>) -> Result<(), String> {
    result.map_err(|e| format!("the control must be accepted, or the rejection proves nothing: {e}"))?;
    match added.last() {
        Some(BroadcastOutcome::Accepted) => Ok(()),
        _ => Err(format!("the control never had a spend accepted by the node: {added:?}")),
    }
}

impl Provider for LoggingRPCProvider {
    fn get_transaction(&self, txid: &str) -> Result<TransactionData, String> {
        self.inner.get_transaction(txid)
    }

    fn broadcast(&mut self, tx: &BsvTransaction) -> Result<String, String> {
        let size_bytes = match tx.to_hex() {
            Ok(h) => h.len() / 2,
            Err(_) => 0,
        };
        eprintln!("[runar-integration] tx broadcast: {} bytes", size_bytes);
        self.broadcast_attempts += 1;
        let result = self.inner.broadcast(tx);
        self.broadcast_log.push(classify_broadcast(&result));
        result
    }

    fn get_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        self.inner.get_utxos(address)
    }

    fn get_contract_utxo(&self, script_hash: &str) -> Result<Option<Utxo>, String> {
        self.inner.get_contract_utxo(script_hash)
    }

    fn get_network(&self) -> &str {
        self.inner.get_network()
    }

    fn get_fee_rate(&self) -> Result<i64, String> {
        self.inner.get_fee_rate()
    }

    fn get_raw_transaction(&self, txid: &str) -> Result<String, String> {
        self.inner.get_raw_transaction(txid)
    }
}

// ---------------------------------------------------------------------------
// On-chain state read-back
// ---------------------------------------------------------------------------

/// Fetch `utxo`'s transaction from the node and decode the state section of
/// `utxo.output_index`'s output script using `artifact`'s state field layout.
///
/// This reads the ACTUAL bytes the node accepted, NOT `RunarContract::state()`
/// (the SDK's in-memory next-state prediction). The SDK auto-computes the
/// next state by running the contract's ANF off-chain -- the same IR the
/// compiled Script executes. A miscompilation that makes the on-chain script
/// commit a wrong-but-accepted state can produce an off-chain prediction that
/// silently agrees with it (PALMER-1, commit 23ef2d2b -- "the off-chain
/// interpreter agreed... because it evaluates the same ANF"). Decoding the
/// state section back out of the broadcast transaction's own script bytes
/// does not go through that computation at all.
pub fn read_on_chain_state(
    provider: &dyn Provider,
    artifact: &RunarArtifact,
    utxo: &Utxo,
) -> HashMap<String, SdkValue> {
    let tx = provider
        .get_transaction(&utxo.txid)
        .unwrap_or_else(|e| panic!("read_on_chain_state: get_transaction({}): {}", utxo.txid, e));
    let output = tx.outputs.get(utxo.output_index as usize).unwrap_or_else(|| {
        panic!(
            "read_on_chain_state: tx {} has no output {}",
            utxo.txid, utxo.output_index
        )
    });
    extract_state_from_script(artifact, &output.script)
        .unwrap_or_else(|e| {
            panic!(
                "read_on_chain_state: tx {} output {} extract failed: {}",
                utxo.txid, utxo.output_index, e
            )
        })
        .unwrap_or_else(|| {
            panic!(
                "read_on_chain_state: tx {} output {} script has no decodable state section",
                utxo.txid, utxo.output_index
            )
        })
}

// ---------------------------------------------------------------------------
// Compile helpers
// ---------------------------------------------------------------------------

/// Project root (two levels up from integration/rust/).
fn project_root() -> String {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    // manifest_dir = .../integration/rust
    let p = std::path::Path::new(manifest_dir)
        .parent()
        .and_then(|p| p.parent())
        .expect("could not resolve project root");
    p.to_string_lossy().to_string()
}

/// Compile a contract from a source file path relative to the project root.
/// Returns the SDK-compatible `RunarArtifact`.
pub fn compile_contract(source_path: &str) -> RunarArtifact {
    let root = project_root();
    let abs_path = format!("{}/{}", root, source_path);
    let source = std::fs::read_to_string(&abs_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", abs_path, e));
    let file_name = std::path::Path::new(&abs_path)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "contract.ts".to_string());
    compile_source(&source, &file_name)
}

/// Compile a contract from source code and a file name.
/// Returns the SDK-compatible `RunarArtifact`.
pub fn compile_source(source: &str, file_name: &str) -> RunarArtifact {
    let compiler_artifact =
        runar_compiler_rust::compile_from_source_str(source, Some(file_name))
            .unwrap_or_else(|e| panic!("compile failed for {}: {}", file_name, e));

    // Bridge: serialize compiler artifact to JSON, deserialize into SDK artifact.
    let json = serde_json::to_string(&compiler_artifact)
        .expect("failed to serialize compiler artifact");
    serde_json::from_str::<RunarArtifact>(&json)
        .expect("failed to deserialize SDK artifact from compiler JSON")
}

// ---------------------------------------------------------------------------
// Provider / Node helpers
// ---------------------------------------------------------------------------

/// Create a regtest provider. Returns a `LoggingRPCProvider` which wraps
/// the SDK's `RPCProvider` and prints the raw tx size in bytes on every
/// broadcast — see the `[runar-integration] tx broadcast: <N> bytes` line
/// surfaced in CI logs by every language's integration suite.
pub fn create_provider() -> LoggingRPCProvider {
    let url = std::env::var("RPC_URL").unwrap_or_else(|_| "http://localhost:18332".to_string());
    let user = std::env::var("RPC_USER").unwrap_or_else(|_| "bitcoin".to_string());
    let pass = std::env::var("RPC_PASS").unwrap_or_else(|_| "bitcoin".to_string());
    LoggingRPCProvider::new(RPCProvider::new_regtest(&url, &user, &pass))
}

/// Fail fast if the regtest node is not reachable. Called by each integration
/// test at entry — panics (hard fail) with a descriptive message so CI and
/// local runs surface missing-node as a real error instead of a silent pass.
pub fn skip_if_no_node() {
    if !is_node_available() {
        panic!(
            "regtest node not available at {}. Integration tests require a live node. \
             Start with `./integration/regtest.sh start` before running integration tests.",
            std::env::var("RPC_URL").unwrap_or_else(|_| "http://localhost:18332".to_string()),
        );
    }
    require_regtest();
}

/// Refuse anything but a regtest node, given a `getblockchaininfo` result
/// (GK-BUG-001). Mirrors Go `EnsureRegtest` / Java `ensureRegtest`.
pub fn check_regtest_chain(info: &serde_json::Value) -> Result<(), String> {
    match info.get("chain").and_then(|c| c.as_str()) {
        Some("regtest") => Ok(()),
        Some(other) => Err(format!(
            "SAFETY: connected to {:?} network, not regtest! Refusing to fund or mine.",
            other
        )),
        None => Err(
            "SAFETY: getblockchaininfo has no 'chain' field, not regtest! Refusing to fund or mine."
                .to_string(),
        ),
    }
}

/// Panic unless the configured node reports chain == "regtest".
pub fn require_regtest() {
    let info = rpc_call("getblockchaininfo", &[])
        .unwrap_or_else(|e| panic!("SAFETY: cannot query getblockchaininfo: {}", e));
    if let Err(e) = check_regtest_chain(&info) {
        panic!("{}", e);
    }
}

/// Returns true if the regtest node responds to `getblockcount`.
pub fn is_node_available() -> bool {
    match rpc_call("getblockcount", &[]) {
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Make a raw JSON-RPC call to the Bitcoin node.
pub fn rpc_call(method: &str, params: &[serde_json::Value]) -> Result<serde_json::Value, String> {
    let url = std::env::var("RPC_URL").unwrap_or_else(|_| "http://localhost:18332".to_string());
    let user = std::env::var("RPC_USER").unwrap_or_else(|_| "bitcoin".to_string());
    let pass = std::env::var("RPC_PASS").unwrap_or_else(|_| "bitcoin".to_string());

    let body = serde_json::json!({
        "jsonrpc": "1.0",
        "id": "runar-rust-test",
        "method": method,
        "params": params,
    });
    let body_str = body.to_string();

    // Parse URL
    let stripped = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(&url);
    let (host_port, path) = if let Some(idx) = stripped.find('/') {
        (&stripped[..idx], &stripped[idx..])
    } else {
        (stripped, "/")
    };

    // Base64 auth
    let auth = base64_encode(&format!("{}:{}", user, pass));

    let request = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Authorization: Basic {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        path, host_port, auth, body_str.len(), body_str,
    );

    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| format!("connect to {}: {}", host_port, e))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .map_err(|e| format!("set timeout: {}", e))?;
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write: {}", e))?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|e| format!("read: {}", e))?;

    let body_start = response
        .find("\r\n\r\n")
        .ok_or_else(|| "no HTTP body separator".to_string())?;
    let json_str = &response[body_start + 4..];

    // Handle chunked transfer encoding
    let json_str = if response.contains("Transfer-Encoding: chunked") {
        decode_chunked(json_str)?
    } else {
        json_str.to_string()
    };

    let json: serde_json::Value = serde_json::from_str(&json_str)
        .map_err(|e| format!("parse response: {} (body: {})", e, &json_str[..json_str.len().min(200)]))?;

    if let Some(err) = json.get("error") {
        if !err.is_null() {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown error");
            return Err(format!("RPC {}: {}", method, msg));
        }
    }

    Ok(json["result"].clone())
}

/// Mine the specified number of blocks on regtest.
pub fn mine(blocks: usize) {
    rpc_call("generate", &[serde_json::Value::from(blocks as u64)])
        .expect("failed to mine blocks");
}

/// Fund an address with the given BTC amount on regtest.
pub fn fund_address(address: &str, amount: f64) {
    // Never spend from a non-regtest node's wallet, whoever calls this.
    require_regtest();
    // Import address so listunspent can find it
    let _ = rpc_call(
        "importaddress",
        &[
            serde_json::Value::from(address),
            serde_json::Value::from(""),
            serde_json::Value::from(false),
        ],
    );
    rpc_call(
        "sendtoaddress",
        &[
            serde_json::Value::from(address),
            serde_json::Value::from(amount),
        ],
    )
    .expect("failed to fund address");
    mine(1);
}

// ---------------------------------------------------------------------------
// Wallet helpers
// ---------------------------------------------------------------------------

/// A test wallet with keys and a signer ready for regtest.
pub struct TestWallet {
    pub priv_key_hex: String,
    pub pub_key_hex: String,
    pub pub_key_hash: String,
    pub address: String,
}

/// Counter for deterministic sequential keys. The base is seeded from the
/// process ID (once) to avoid collisions between parallel test processes; the
/// counter only ever holds an offset from it, so there is no first-call
/// special case for concurrent threads to race on (F-0239).
static WALLET_INDEX: AtomicU64 = AtomicU64::new(0);
static WALLET_SEED: OnceLock<u64> = OnceLock::new();

fn next_wallet_index() -> u64 {
    let seed = *WALLET_SEED.get_or_init(|| std::process::id() as u64 * 1000);
    seed + WALLET_INDEX.fetch_add(1, Ordering::Relaxed)
}

/// Generate a deterministic key from a sequential counter.
/// Does NOT fund the address.
pub fn create_wallet() -> TestWallet {
    let idx = next_wallet_index();
    let mut key_bytes = [0u8; 32];
    key_bytes[24..32].copy_from_slice(&idx.to_be_bytes());
    let signing_key = SigningKey::from_bytes((&key_bytes).into())
        .expect("valid private key");
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_sec1_point(true);
    let pubkey_bytes = point.as_bytes();

    let priv_key_hex = hex_encode(&signing_key.to_bytes()[..]);
    let pub_key_hex = hex_encode(pubkey_bytes);

    // hash160 = RIPEMD160(SHA256(compressed_pubkey))
    let sha_hash = Sha256::digest(pubkey_bytes);
    let pkh = Ripemd160::digest(sha_hash);
    let pub_key_hash = hex_encode(&pkh);

    let address = regtest_address(&pub_key_hash);

    TestWallet {
        priv_key_hex,
        pub_key_hex,
        pub_key_hash,
        address,
    }
}

/// Create a funded wallet and return (ExternalSigner wrapping LocalSigner, TestWallet).
/// The ExternalSigner returns the regtest address but delegates signing to LocalSigner.
pub fn create_funded_wallet(
    _provider: &mut LoggingRPCProvider,
) -> (Box<dyn Signer>, TestWallet) {
    let wallet = create_wallet();
    fund_address(&wallet.address, 1.0);

    let local_signer = LocalSigner::new(&wallet.priv_key_hex)
        .expect("failed to create LocalSigner");

    // Capture values for closures
    let pub_key = wallet.pub_key_hex.clone();
    let addr = wallet.address.clone();

    let external_signer = ExternalSigner::new(
        move || Ok(pub_key.clone()),
        move || Ok(addr.clone()),
        move |tx_hex: &str,
              input_index: usize,
              subscript: &str,
              satoshis: i64,
              sig_hash_type: Option<u32>| {
            local_signer.sign(tx_hex, input_index, subscript, satoshis, sig_hash_type)
        },
    );

    (Box::new(external_signer), wallet)
}

// ---------------------------------------------------------------------------
// Address derivation
// ---------------------------------------------------------------------------

/// Derive a regtest P2PKH address from a hex-encoded pubKeyHash.
/// Regtest uses version byte 0x6f.
fn regtest_address(pub_key_hash_hex: &str) -> String {
    let pkh = hex_decode(pub_key_hash_hex).expect("invalid pubKeyHash hex");
    let mut payload = vec![0x6fu8];
    payload.extend_from_slice(&pkh);

    // Base58Check: payload + first 4 bytes of SHA256(SHA256(payload))
    let hash1 = Sha256::digest(&payload);
    let hash2 = Sha256::digest(hash1);
    let checksum = &hash2[..4];

    let mut full = payload;
    full.extend_from_slice(checksum);
    base58_encode(&full)
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

const BASE58_ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(data: &[u8]) -> String {
    // Count leading zeros
    let leading_zeros = data.iter().take_while(|&&b| b == 0).count();

    // Convert to a big number (big-endian)
    let mut num = Vec::new();
    for &byte in data {
        let mut carry = byte as u32;
        for digit in num.iter_mut() {
            carry += (*digit as u32) * 256;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            num.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut result = String::new();
    // Leading '1's for each leading zero byte
    for _ in 0..leading_zeros {
        result.push('1');
    }
    // Digits in reverse order
    for &digit in num.iter().rev() {
        result.push(BASE58_ALPHABET[digit as usize] as char);
    }
    result
}

fn base64_encode(input: &str) -> String {
    const TABLE: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut result = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        result.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < bytes.len() {
            result.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if i + 2 < bytes.len() {
            result.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        i += 3;
    }
    result
}

fn decode_chunked(input: &str) -> Result<String, String> {
    let mut result = String::new();
    let mut remaining = input;
    loop {
        let remaining_trimmed = remaining.trim_start();
        if remaining_trimmed.is_empty() {
            break;
        }
        let line_end = remaining_trimmed
            .find("\r\n")
            .unwrap_or(remaining_trimmed.len());
        let size_str = &remaining_trimmed[..line_end];
        let size = usize::from_str_radix(size_str.trim(), 16)
            .map_err(|e| format!("chunked decode: bad size '{}': {}", size_str, e))?;
        if size == 0 {
            break;
        }
        let data_start = line_end + 2;
        if data_start + size > remaining_trimmed.len() {
            result.push_str(&remaining_trimmed[data_start..]);
            break;
        }
        result.push_str(&remaining_trimmed[data_start..data_start + size]);
        remaining = &remaining_trimmed[data_start + size..];
        if remaining.starts_with("\r\n") {
            remaining = &remaining[2..];
        }
    }
    Ok(result)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err("odd-length hex string".to_string());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| format!("invalid hex at position {}", i))
        })
        .collect()
}

// ---------------------------------------------------------------------------
// GK-BUG-001: chain guard unit tests (offline — no node needed)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod regtest_guard_tests {
    use super::check_regtest_chain;
    use serde_json::json;

    #[test]
    fn regtest_chain_is_accepted() {
        assert!(check_regtest_chain(&json!({"chain": "regtest", "blocks": 101})).is_ok());
    }

    #[test]
    fn mainnet_is_refused() {
        let err = check_regtest_chain(&json!({"chain": "main"})).unwrap_err();
        assert!(err.contains("SAFETY") && err.contains("main"), "{}", err);
    }

    #[test]
    fn testnet_is_refused() {
        let err = check_regtest_chain(&json!({"chain": "test"})).unwrap_err();
        assert!(err.contains("SAFETY") && err.contains("not regtest"), "{}", err);
    }

    #[test]
    fn missing_chain_field_is_refused() {
        let err = check_regtest_chain(&json!({"blocks": 5})).unwrap_err();
        assert!(err.contains("SAFETY"), "{}", err);
    }
}

// ---------------------------------------------------------------------------
// Hybrid wallets
// ---------------------------------------------------------------------------

/// Deploy a hybrid wallet, then prove on the node that the second signature is
/// what guards it.
///
/// The hybrid wallets (P256Wallet, P384Wallet, PostQuantumWallet,
/// SPHINCSWallet) lock to `(hash160(ecdsaPubKey), hash160(second_pk))` and need
/// a second signature, made by `sign`, over the ECDSA signature bytes.
/// `contract.call()` cannot drive that: it only produces the ECDSA signature
/// after the other arguments are fixed. So the spend is built by hand: one input
/// (the contract UTXO), one P2PKH output, unlocked by
/// `<secondSig> <second_pk> <ecdsaSig> <ecdsaPubKey>`.
///
/// The refused spend is the attack the contracts stop: a valid ECDSA signature
/// the second key's holder never authorised. The second signature is genuine but
/// covers other bytes, so only the second verifier can refuse it. The honest
/// spend of the same UTXO must then be accepted.
pub fn assert_only_change_rejected_hybrid(
    source_path: &str,
    second_pk: &[u8],
    sign: impl Fn(&[u8]) -> Vec<u8>,
) {
    use runar_lang::sdk::state::encode_push_data;
    const SATOSHIS: i64 = 50_000;

    let mut provider = create_provider();
    let (signer, wallet) = create_funded_wallet(&mut provider);
    let second_pk_hash = hex_encode(&Ripemd160::digest(Sha256::digest(second_pk)));
    let mut contract = RunarContract::new(
        compile_contract(source_path),
        vec![SdkValue::Bytes(wallet.pub_key_hash.clone()), SdkValue::Bytes(second_pk_hash)],
    );
    contract
        .deploy(&mut provider, &*signer, &DeployOptions { satoshis: SATOSHIS, ..Default::default() })
        .expect("hybrid wallet deploy failed");
    let utxo = contract.get_utxo().expect("UTXO after deploy").clone();

    let mut prev_txid = hex_decode(&utxo.txid).expect("txid hex");
    prev_txid.reverse();
    let unsigned = format!(
        "0100000001{}{}00ffffffff01{}1976a914{}88ac00000000",
        hex_encode(&prev_txid),
        hex_encode(&utxo.output_index.to_le_bytes()),
        hex_encode(&(SATOSHIS - 1_000).to_le_bytes()),
        wallet.pub_key_hash,
    );
    // The unlocking script is not part of the BIP-143 preimage, so this
    // signature stays valid whatever is pushed next to it.
    let ecdsa_sig_hex = signer
        .sign(&unsigned, 0, &utxo.script, utxo.satoshis, None)
        .expect("ECDSA sign");
    let ecdsa_sig = hex_decode(&ecdsa_sig_hex).expect("signature hex");
    let mut other = ecdsa_sig.clone();
    other[0] ^= 0xff;

    assert_only_change_rejected(&mut provider, other, ecdsa_sig, |provider, message| {
        let unlock: String = [&hex_encode(&sign(&message)), &hex_encode(second_pk), &ecdsa_sig_hex, &wallet.pub_key_hex]
            .iter()
            .map(|h| encode_push_data(h))
            .collect();
        let mut tx = BsvTransaction::from_hex(&unsigned).expect("spend tx hex");
        tx.inputs[0].unlocking_script = Some(bsv::script::UnlockingScript::from_hex(&unlock).expect("unlock hex"));
        provider.broadcast(&tx)
    });
}

// Node-free: the classification and the rejection check run in every test
// binary that includes this module, with no node and no `regtest` feature.
#[cfg(test)]
mod node_rejection_tests {
    use super::{check_control_accepted, check_node_rejected, classify_broadcast, BroadcastOutcome, SCRIPT_VERIFY_FAILED};

    const NODE_MSG: &str =
        "mandatory-script-verify-flag-failed (Script failed an OP_EQUALVERIFY operation)";

    #[test]
    fn classifies_the_rpc_provider_messages() {
        assert_eq!(classify_broadcast(&Ok("ab".repeat(32))), BroadcastOutcome::Accepted);
        assert_eq!(
            classify_broadcast(&Err(format!("RPC sendrawtransaction: {NODE_MSG}"))),
            BroadcastOutcome::NodeRejected(NODE_MSG.to_string())
        );
        let mined = "broadcast succeeded (txid ab) but auto-mine failed: RPC generate: Method not found";
        assert_eq!(
            classify_broadcast(&Err(mined.to_string())),
            BroadcastOutcome::AcceptedMineFailed(mined.to_string())
        );
        let transport = "RPC connect to localhost:18332: Connection refused";
        assert_eq!(classify_broadcast(&Err(transport.to_string())), BroadcastOutcome::Other(transport.to_string()));
    }

    // R2-NEGATIVES: the case a bare `is_err()` let through. The node ACCEPTED
    // the attack, the confirming mine failed, and the call returned Err.
    #[test]
    fn an_accepted_tx_whose_mine_failed_is_not_a_rejection() {
        let added = [BroadcastOutcome::AcceptedMineFailed(
            "broadcast succeeded (txid ab) but auto-mine failed: x".into(),
        )];
        let why = check_node_rejected(&added, "broadcast succeeded (txid ab) but auto-mine failed: x", SCRIPT_VERIFY_FAILED)
            .unwrap_err();
        assert!(why.contains("ACCEPTED"), "{why}");
    }

    #[test]
    fn an_sdk_side_failure_is_not_a_rejection() {
        let why = check_node_rejected(&[], "fetching utxos: RPC listunspent: boom", SCRIPT_VERIFY_FAILED).unwrap_err();
        assert!(why.contains("never handed a transaction"), "{why}");
    }

    #[test]
    fn a_transport_failure_is_not_a_rejection() {
        let added = [BroadcastOutcome::Other("RPC connect to x: refused".into())];
        let why = check_node_rejected(&added, "RPC connect to x: refused", SCRIPT_VERIFY_FAILED).unwrap_err();
        assert!(why.contains("never ruled"), "{why}");
    }

    #[test]
    fn a_rejection_for_another_reason_is_refused() {
        let added = [BroadcastOutcome::NodeRejected("Missing inputs".into())];
        let why = check_node_rejected(&added, "Missing inputs", SCRIPT_VERIFY_FAILED).unwrap_err();
        assert!(why.contains("wrong reason"), "{why}");
    }

    #[test]
    fn a_genuine_script_rejection_passes() {
        let added = [BroadcastOutcome::NodeRejected(NODE_MSG.into())];
        check_node_rejected(&added, NODE_MSG, SCRIPT_VERIFY_FAILED).unwrap();
    }

    // F-0259: a rejection counts only if its control was accepted.
    #[test]
    fn a_control_counts_only_when_the_node_accepted_it() {
        let refused = [BroadcastOutcome::NodeRejected(NODE_MSG.into())];
        let why = check_control_accepted(&refused, Err(NODE_MSG.into())).unwrap_err();
        assert!(why.contains("control must be accepted"), "{why}");
        let why = check_control_accepted(&[], Ok(())).unwrap_err();
        assert!(why.contains("never had a spend accepted"), "{why}");
        check_control_accepted(&[BroadcastOutcome::Accepted], Ok(())).unwrap();
    }
}
