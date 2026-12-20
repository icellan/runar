//! BRC-100 wallet integration — WalletClient trait, WalletProvider, and WalletSigner.
//!
//! Provides a bridge between a BRC-100 compatible wallet and the Rúnar SDK's
//! Provider and Signer traits. The wallet handles key derivation, signing, and
//! UTXO management, while the provider layer handles ARC broadcast and overlay
//! transaction lookups.

use std::collections::HashMap;
use bsv::transaction::Transaction as BsvTransaction;
use sha2::{Sha256, Digest};
use ripemd::Ripemd160;
use serde_json::Value;
use super::types::{RunarArtifact, TransactionData, TxInput, TxOutput, Utxo};
use super::provider::Provider;
use super::signer::Signer;
use super::oppushtx;
use super::script_utils::build_p2pkh_script;
use super::errors::{assert_script_hex_under_limit, MAX_SCRIPT_BYTES};
use super::unsound_primitives::assert_unsound_primitives_acknowledged;

// ---------------------------------------------------------------------------
// WalletClient trait
// ---------------------------------------------------------------------------

/// Output specification for a wallet action.
#[derive(Debug, Clone)]
pub struct WalletActionOutput {
    /// Hex-encoded locking script.
    pub locking_script: String,
    /// Amount in satoshis.
    pub satoshis: i64,
    /// Human-readable description for the output.
    pub output_description: String,
    /// Wallet basket to tag the output in.
    pub basket: Option<String>,
    /// Tags for the output within the basket.
    pub tags: Option<Vec<String>>,
}

/// Result of a wallet action (create transaction).
#[derive(Debug, Clone)]
pub struct WalletActionResult {
    /// Transaction ID of the created transaction.
    pub txid: String,
    /// Raw transaction bytes (Atomic BEEF or raw hex), if available.
    pub tx: Option<Vec<u8>>,
}

/// A single output returned from wallet UTXO listing.
#[derive(Debug, Clone)]
pub struct WalletOutput {
    /// Outpoint in "txid.vout" format.
    pub outpoint: String,
    /// Amount in satoshis.
    pub satoshis: i64,
    /// Hex-encoded locking script, if requested.
    pub locking_script: Option<String>,
    /// Whether this output is spendable.
    pub spendable: bool,
}

/// Abstraction over a BRC-100 compatible wallet.
///
/// Implementations bridge to a concrete wallet (e.g. MetaNet Client, browser
/// extension, or a mock for testing). All methods are synchronous in this Rust
/// SDK; async wallet backends should be wrapped at the integration boundary.
pub trait WalletClient {
    /// Get the public key for a given protocol ID and key ID.
    ///
    /// `protocol_id` is a tuple of (security_level, protocol_name).
    /// Returns the hex-encoded compressed public key (33 bytes = 66 hex chars).
    fn get_public_key(
        &self,
        protocol_id: &(u32, &str),
        key_id: &str,
    ) -> Result<String, String>;

    /// Create a signature over a pre-computed hash.
    ///
    /// The wallet signs `hash_to_sign` directly (no additional hashing).
    /// Returns the DER-encoded signature bytes.
    fn create_signature(
        &self,
        hash_to_sign: &[u8],
        protocol_id: &(u32, &str),
        key_id: &str,
    ) -> Result<Vec<u8>, String>;

    /// Create a wallet action (a transaction with specified outputs).
    ///
    /// The wallet handles input selection, signing, and fee calculation internally.
    fn create_action(
        &self,
        description: &str,
        outputs: &[WalletActionOutput],
    ) -> Result<WalletActionResult, String>;

    /// List outputs from a wallet basket, filtered by tags.
    ///
    /// Returns up to `limit` outputs that match all specified tags.
    fn list_outputs(
        &self,
        basket: &str,
        tags: &[&str],
        limit: usize,
    ) -> Result<Vec<WalletOutput>, String>;
}

// ---------------------------------------------------------------------------
// WalletProvider options
// ---------------------------------------------------------------------------
/// GorillaPool's MAINNET ARC endpoint. No longer the default; pass it as
/// `arc_url` to keep broadcasting there.
pub const MAINNET_ARC_URL: &str = "https://arc.gorillapool.io";

/// The default broadcasters: the BSV Association's public BSV Broadcaster
/// endpoints (called Arcade before 0.19.0, hence the hostnames). One per
/// network, so the default always matches `network` — see R-179. BSV
/// Broadcaster submits at `POST /tx`, not ARC's `POST /v1/tx`.
pub const BSV_BROADCASTER_MAINNET_URL: &str = "https://arcade-us-1.bsvblockchain.tech";
/// The testnet BSV Broadcaster endpoint; see [`BSV_BROADCASTER_MAINNET_URL`].
pub const BSV_BROADCASTER_TESTNET_URL: &str = "https://arcade-v2-testnet-us-1.bsvblockchain.tech";


/// Options for constructing a WalletProvider.
pub struct WalletProviderOptions<W: WalletClient> {
    /// The BRC-100 wallet client.
    pub wallet: W,
    /// A WalletSigner derived from the same wallet.
    pub signer: WalletSigner<W>,
    /// Wallet basket name for UTXO management.
    pub basket: String,
    /// Tag for funding UTXOs within the basket (default: "funding").
    pub funding_tag: Option<String>,
    /// ARC broadcast endpoint (default: BSV Broadcaster for `network`).
    pub arc_url: Option<String>,
    /// Overlay service URL for tx lookups (optional).
    pub overlay_url: Option<String>,
    /// Network (default: "mainnet").
    pub network: Option<String>,
    /// Fee rate in sats/KB (default: 100).
    pub fee_rate: Option<i64>,
}

// ---------------------------------------------------------------------------
// Broadcaster trait (issue #107 — shared-broadcaster injection)
// ---------------------------------------------------------------------------

/// Minimal, synchronous transaction broadcaster injection point (issue #107).
///
/// Lets the SDK and a downstream layer (e.g. wallet-toolbox) broadcast through
/// **one** shared instance/configuration rather than `WalletProvider`'s
/// hardcoded ARC URL. When both layers share a broadcaster, parent and child
/// transactions land at the same ARC deployment, avoiding the
/// `SEEN_IN_ORPHAN_MEMPOOL` divergence described in the issue.
///
/// This is deliberately a *synchronous* trait matching the runar-rs SDK's
/// existing blocking (`ureq`) transport and the `Provider::broadcast` error
/// shape (`Result<String, String>`). The canonical
/// `bsv::transaction::Broadcaster` is `#[async_trait]`; adopting it directly
/// here would force a full async runtime into an otherwise-synchronous SDK.
/// A consumer holding a canonical async broadcaster wraps it in a thin adapter
/// that `block_on`s their runtime and flattens the structured failure into the
/// `Err(String)` shape.
pub trait Broadcaster {
    /// Broadcast a transaction. Returns `Ok(txid)` on success, or `Err(message)`
    /// on failure (any structured failure flattened into the message).
    fn broadcast(&self, tx: &BsvTransaction) -> Result<String, String>;
}

// ---------------------------------------------------------------------------
// WalletProvider
// ---------------------------------------------------------------------------

/// Provider implementation that uses a BRC-100 wallet for UTXO management
/// and BSV Broadcaster (or ARC, when `arc_url` is set) for broadcast.
///
/// Mirrors the TypeScript `WalletProvider` from `runar-sdk`.
pub struct WalletProvider<W: WalletClient> {
    wallet: W,
    protocol_id: (u32, String),
    key_id: String,
    basket: String,
    funding_tag: String,
    /// The caller's ARC endpoint, if any.
    arc_url: Option<String>,
    /// Where `broadcast` posts: ARC's `/v1/tx` or BSV Broadcaster's `/tx`.
    /// Empty when the network has no default and no `arc_url` was given.
    broadcast_url: String,
    overlay_url: Option<String>,
    network: String,
    fee_rate: i64,
    tx_cache: HashMap<String, String>,
    /// Cached public key from the wallet (lazily computed).
    cached_pub_key: Option<String>,
    /// Optional injected broadcaster (issue #107). When set, `broadcast()`
    /// delegates here instead of the hardcoded ARC URL path.
    broadcaster: Option<Box<dyn Broadcaster>>,
    /// N-040: bounds the ARC `/v1/tx` broadcast request. Without it, a hung
    /// ARC deployment (accepts the connection, never responds) blocks
    /// `broadcast()` forever — ureq's default has no read timeout. Default:
    /// 30s; override with `with_arc_timeout`.
    arc_timeout: std::time::Duration,
}

impl<W: WalletClient> WalletProvider<W> {
    /// Create a new WalletProvider.
    ///
    /// `protocol_id` and `key_id` are used for key derivation from the wallet.
    pub fn new(
        wallet: W,
        protocol_id: (u32, String),
        key_id: String,
        basket: String,
        funding_tag: Option<String>,
        arc_url: Option<String>,
        overlay_url: Option<String>,
        network: Option<String>,
        fee_rate: Option<i64>,
    ) -> Self {
        let resolved_network = network.unwrap_or_else(|| "mainnet".to_string());
        // R-179: the default endpoint is derived from the network, so a
        // provider the caller did not point anywhere broadcasts to the network
        // it reports. An explicit arc_url is the caller's choice and is used as
        // given. `new` returns Self and cannot refuse, so a network with no
        // default is left with an empty broadcast_url and `broadcast` refuses.
        let broadcast_url = match (&arc_url, resolved_network.as_str()) {
            (Some(arc), _) => format!("{}/v1/tx", arc),
            (None, "mainnet") => format!("{}/tx", BSV_BROADCASTER_MAINNET_URL),
            (None, "testnet") => format!("{}/tx", BSV_BROADCASTER_TESTNET_URL),
            (None, _) => String::new(),
        };
        WalletProvider {
            wallet,
            protocol_id,
            key_id,
            basket,
            funding_tag: funding_tag.unwrap_or_else(|| "funding".to_string()),
            arc_url,
            broadcast_url,
            overlay_url,
            network: resolved_network.clone(),
            fee_rate: fee_rate.unwrap_or(100),
            tx_cache: HashMap::new(),
            cached_pub_key: None,
            broadcaster: None,
            arc_timeout: std::time::Duration::from_secs(30),
        }
    }

    /// Override the ARC broadcast request timeout (N-040). Default: 30s.
    pub fn with_arc_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.arc_timeout = timeout;
        self
    }

    /// Inject a shared broadcaster (issue #107).
    ///
    /// Additive and non-breaking: `broadcast()` delegates to `broadcaster` when
    /// set, else falls back to the default endpoint. Consumes and returns
    /// `self` for builder-style chaining, e.g.
    /// `WalletProvider::new(..).with_broadcaster(Box::new(my_broadcaster))`.
    pub fn with_broadcaster(mut self, broadcaster: Box<dyn Broadcaster>) -> Self {
        self.broadcaster = Some(broadcaster);
        self
    }

    /// Cache a raw transaction hex by its txid (for EF parent lookups).
    pub fn cache_tx(&mut self, txid: &str, raw_hex: &str) {
        self.tx_cache.insert(txid.to_string(), raw_hex.to_string());
    }

    /// Get the derived public key from the wallet, caching the result.
    fn get_derived_pub_key(&mut self) -> Result<String, String> {
        if let Some(ref pk) = self.cached_pub_key {
            return Ok(pk.clone());
        }
        let pid = (self.protocol_id.0, self.protocol_id.1.as_str());
        let pk = self.wallet.get_public_key(&pid, &self.key_id)?;
        self.cached_pub_key = Some(pk.clone());
        Ok(pk)
    }

    /// Ensure there are enough P2PKH funding UTXOs in the wallet basket.
    /// Creates a new funding UTXO via the wallet if the balance is insufficient.
    pub fn ensure_funding(&mut self, min_satoshis: i64) -> Result<(), String> {
        let pub_key = self.get_derived_pub_key()?;
        let expected_script = build_p2pkh_script(&pub_key);
        let tags: Vec<&str> = vec![&self.funding_tag];

        let outputs = self.wallet.list_outputs(&self.basket, &tags, 100)?;

        let total_available: i64 = outputs
            .iter()
            .filter(|o| {
                o.spendable
                    && o.locking_script
                        .as_ref()
                        .map_or(false, |s| s == &expected_script)
            })
            .map(|o| o.satoshis)
            .sum();

        if total_available >= min_satoshis {
            return Ok(());
        }

        let fund_amount = min_satoshis - total_available;
        let funding_tag = self.funding_tag.clone();
        let basket = self.basket.clone();

        let result = self.wallet.create_action(
            "Runar contract funding",
            &[WalletActionOutput {
                locking_script: expected_script,
                satoshis: fund_amount,
                output_description: "Funding UTXO".to_string(),
                basket: Some(basket),
                tags: Some(vec![funding_tag]),
            }],
        )?;

        // Cache the funding tx for future EF lookups
        if !result.txid.is_empty() {
            if let Some(ref tx_bytes) = result.tx {
                let raw_hex = bytes_to_hex(tx_bytes);
                self.tx_cache.insert(result.txid.clone(), raw_hex);
            }
        }

        Ok(())
    }
}

impl<W: WalletClient> Provider for WalletProvider<W> {
    fn get_utxos(&self, _address: &str) -> Result<Vec<Utxo>, String> {
        let pub_key = self.cached_pub_key.as_ref().ok_or_else(|| {
            "WalletProvider: public key not cached. Call ensure_funding() or get_derived_pub_key() first.".to_string()
        })?;
        let expected_script = build_p2pkh_script(pub_key);
        let funding_tag = self.funding_tag.clone();
        let tags: Vec<&str> = vec![&funding_tag];

        let outputs = self.wallet.list_outputs(&self.basket, &tags, 100)?;

        let mut utxos = Vec::new();
        for out in outputs {
            if !out.spendable {
                continue;
            }
            if let Some(ref script) = out.locking_script {
                if script != &expected_script {
                    continue;
                }
            } else {
                continue;
            }

            // Parse outpoint "txid.vout"
            let parts: Vec<&str> = out.outpoint.splitn(2, '.').collect();
            if parts.len() != 2 {
                continue;
            }
            let txid = parts[0].to_string();
            let output_index: u32 = parts[1].parse().unwrap_or(0);

            utxos.push(Utxo {
                txid,
                output_index,
                satoshis: out.satoshis,
                script: out.locking_script.unwrap_or_default(),
            });
        }

        Ok(utxos)
    }

    fn broadcast(&mut self, tx: &BsvTransaction) -> Result<String, String> {
        let raw_hex = tx.to_hex().map_err(|e| format!("WalletProvider broadcast: to_hex failed: {}", e))?;
        let raw_bytes = hex_to_bytes(&raw_hex)?;
        let txid = compute_txid(&raw_bytes);

        // Issue #107: when a broadcaster is injected, delegate to it so the SDK
        // and the calling layer share one broadcaster instance/config (avoids
        // parent/child landing at divergent ARC deployments →
        // SEEN_IN_ORPHAN_MEMPOOL). `map` runs the delegated broadcast and drops
        // the immutable borrow of `self.broadcaster` before we mutate tx_cache.
        let injected = self.broadcaster.as_ref().map(|b| b.broadcast(tx));
        if let Some(result) = injected {
            let reported_txid = result?;
            // N-040: same rule as F-042's check_arc_accepted — an injected
            // broadcaster answering with a different transaction's txid must
            // not be treated as having broadcast THIS transaction.
            if reported_txid.to_ascii_lowercase() != txid {
                return Err(format!(
                    "WalletProvider broadcast: injected broadcaster reported txid {} but the transaction sent has txid {}",
                    reported_txid, txid
                ));
            }
            self.tx_cache.insert(reported_txid.clone(), raw_hex);
            return Ok(reported_txid);
        }

        // R-179: see `new` — an empty broadcast_url means a network with no
        // default broadcaster was built without naming its own endpoint.
        if self.broadcast_url.is_empty() {
            return Err(format!(
                "WalletProvider broadcast: no default broadcaster for network '{}'; \
                 pass arc_url explicitly",
                self.network
            ));
        }
        let service = if self.arc_url.is_some() { "ARC" } else { "BSV Broadcaster" };

        // POST to BSV Broadcaster (or ARC) as application/octet-stream
        let arc_endpoint = self.broadcast_url.clone();
        match ureq::post(&arc_endpoint)
            .timeout(self.arc_timeout)
            .set("Content-Type", "application/octet-stream")
            .send_bytes(&raw_bytes)
        {
            // 2xx: the broadcaster answered; the body still has to say it
            // ACCEPTED this tx (F-042).
            Ok(resp) => {
                let body = resp.into_string().map_err(|e| {
                    format!("WalletProvider broadcast: reading {} response from {}: {}", service, arc_endpoint, e)
                })?;
                let txid = check_arc_accepted(&body, &txid)?;
                self.tx_cache.insert(txid.clone(), raw_hex);
                Ok(txid)
            }
            // Non-2xx (e.g. HTTP 461 — "Script evaluated ... false/empty top
            // stack element", the canonical NULLFAIL / preimage-mismatch
            // rejection). ureq surfaces this as Error::Status. Do NOT swallow
            // it as a success — the tx is NOT on chain.
            Err(ureq::Error::Status(code, resp)) => {
                let body = resp.into_string().unwrap_or_default();
                Err(format!(
                    "WalletProvider broadcast: {} HTTP {} from {}: {}",
                    service, code, arc_endpoint, body
                ))
            }
            // Transport failure (connection refused, DNS, TLS handshake). The
            // broadcast was never attempted/completed — surface it rather than
            // returning a synthetic txid the caller would treat as broadcast.
            Err(e) => Err(format!(
                "WalletProvider broadcast: {} network error against {}: {}",
                service, arc_endpoint, e
            )),
        }
    }

    fn get_transaction(&self, txid: &str) -> Result<TransactionData, String> {
        // Check local cache first
        if let Some(raw) = self.tx_cache.get(txid) {
            // Best-effort: parse the cached bytes to populate inputs/outputs so
            // callers (e.g. RunarContract::from_txid indexing tx.outputs[i]) can
            // find the contract UTXO. Unparseable cache (placeholder/partial hex)
            // is NOT fatal — fall back to the raw hex with empty inputs/outputs,
            // preserving the historical cache-hit shape.
            let (version, inputs, outputs, locktime) = match hex_to_bytes(raw)
                .and_then(|bytes| parse_raw_tx(&bytes))
            {
                Ok(parsed) => {
                    let inputs = parsed
                        .inputs
                        .iter()
                        .map(|i| {
                            // Display order = reverse of wire (little-endian) bytes.
                            let mut disp = i.prev_txid_bytes;
                            disp.reverse();
                            TxInput {
                                txid: bytes_to_hex(&disp),
                                output_index: i.prev_output_index,
                                script: bytes_to_hex(&i.script),
                                sequence: i.sequence,
                            }
                        })
                        .collect();
                    let outputs = parsed
                        .outputs
                        .iter()
                        .map(|o| TxOutput {
                            satoshis: o.satoshis as i64,
                            script: bytes_to_hex(&o.script),
                        })
                        .collect();
                    (parsed.version, inputs, outputs, parsed.locktime)
                }
                Err(_) => (1, vec![], vec![], 0),
            };
            return Ok(TransactionData {
                txid: txid.to_string(),
                version,
                inputs,
                outputs,
                locktime,
                raw: Some(raw.clone()),
            });
        }

        // Minimal fallback
        Ok(TransactionData {
            txid: txid.to_string(),
            version: 1,
            inputs: vec![],
            outputs: vec![],
            locktime: 0,
            raw: None,
        })
    }

    fn get_contract_utxo(&self, _script_hash: &str) -> Result<Option<Utxo>, String> {
        // Contract UTXOs typically come from overlay services or app logic.
        Ok(None)
    }

    fn get_network(&self) -> &str {
        &self.network
    }

    fn get_fee_rate(&self) -> Result<i64, String> {
        Ok(self.fee_rate)
    }

    fn get_raw_transaction(&self, txid: &str) -> Result<String, String> {
        // Check local cache
        if let Some(raw) = self.tx_cache.get(txid) {
            return Ok(raw.clone());
        }

        // Try overlay service if configured
        if let Some(ref overlay_url) = self.overlay_url {
            let url = format!("{}/api/tx/{}/hex", overlay_url, txid);
            if let Ok(resp) = ureq::get(&url).call() {
                if let Ok(body) = resp.into_string() {
                    return Ok(body.trim().to_string());
                }
            }
        }

        Err(format!(
            "WalletProvider: could not fetch tx {} (not in cache or overlay)",
            txid
        ))
    }
}

// ---------------------------------------------------------------------------
// WalletSigner
// ---------------------------------------------------------------------------

/// Signer implementation that delegates to a BRC-100 wallet.
///
/// Computes BIP-143 sighash locally, then sends the pre-hashed digest to the
/// wallet for ECDSA signing. Mirrors the TypeScript `WalletSigner`.
pub struct WalletSigner<W: WalletClient> {
    wallet: W,
    protocol_id: (u32, String),
    key_id: String,
    cached_pub_key: Option<String>,
}

impl<W: WalletClient> WalletSigner<W> {
    /// Create a new WalletSigner.
    ///
    /// `protocol_id` is the BRC-100 protocol ID tuple, e.g. `(2, "my app")`.
    /// `key_id` is the key derivation ID, e.g. `"1"`.
    pub fn new(wallet: W, protocol_id: (u32, String), key_id: String) -> Self {
        WalletSigner {
            wallet,
            protocol_id,
            key_id,
            cached_pub_key: None,
        }
    }

    /// Sign a raw sighash directly, without computing BIP-143 from a
    /// transaction context. Useful for multi-signer flows where the sighash
    /// has already been computed by `prepare_call()`.
    ///
    /// Returns the DER-encoded signature hex (without sighash flag byte).
    pub fn sign_hash(&self, sighash: &[u8]) -> Result<String, String> {
        let pid = (self.protocol_id.0, self.protocol_id.1.as_str());
        let der_bytes = self.wallet.create_signature(sighash, &pid, &self.key_id)?;
        Ok(bytes_to_hex(&der_bytes))
    }
}

impl<W: WalletClient> Signer for WalletSigner<W> {
    fn get_public_key(&self) -> Result<String, String> {
        if let Some(ref pk) = self.cached_pub_key {
            return Ok(pk.clone());
        }
        let pid = (self.protocol_id.0, self.protocol_id.1.as_str());
        self.wallet.get_public_key(&pid, &self.key_id)
    }

    fn get_address(&self) -> Result<String, String> {
        let pub_key_hex = self.get_public_key()?;
        let pub_key_bytes = hex_to_bytes(&pub_key_hex)?;

        // hash160 = RIPEMD160(SHA256(pubkey))
        let sha_hash = Sha256::digest(&pub_key_bytes);
        let pkh = Ripemd160::digest(sha_hash);

        // Signer contract: Base58Check P2PKH address, mainnet (0x00) like
        // LocalSigner (F-146; was the raw 40-hex hash160).
        let mut payload = vec![0x00u8];
        payload.extend_from_slice(&pkh);
        Ok(bs58::encode(&payload).with_check().into_string())
    }

    fn sign(
        &self,
        tx_hex: &str,
        input_index: usize,
        subscript: &str,
        satoshis: i64,
        sig_hash_type: Option<u32>,
    ) -> Result<String, String> {
        let flag = sig_hash_type.unwrap_or(SIGHASH_ALL_FORKID);

        // F-040: the subscript is the BIP-143 scriptCode. An empty one yields a
        // signature no OP_CHECKSIG accepts, so refuse it instead of signing.
        if subscript.is_empty() {
            return Err(format!(
                "WalletSigner: refusing to sign input {} with an empty subscript (scriptCode); pass the locking script of the UTXO being spent",
                input_index
            ));
        }

        // 1. Compute BIP-143 sighash from the transaction context
        let tx_bytes = hex_to_bytes(tx_hex)?;
        // F-137: parse + build with the SDK's one BIP-143 builder (oppushtx.rs).
        let tx = oppushtx::parse_raw_tx(&tx_bytes).map_err(|e| format!("WalletSigner: {}", e))?;

        if input_index >= tx.inputs.len() {
            return Err(format!(
                "WalletSigner: input index {} out of range (tx has {} inputs)",
                input_index,
                tx.inputs.len()
            ));
        }

        let subscript_bytes = hex_to_bytes(subscript)?;
        let sighash = sha256d(&oppushtx::bip143_preimage(&tx, input_index, &subscript_bytes, satoshis as u64, flag));

        // 2. Send to wallet for signing
        let pid = (self.protocol_id.0, self.protocol_id.1.as_str());
        let der_bytes = self.wallet.create_signature(&sighash, &pid, &self.key_id)?;

        // 3. Append sighash flag byte
        let mut result = der_bytes;
        result.push(flag as u8);
        Ok(bytes_to_hex(&result))
    }
}

// ---------------------------------------------------------------------------
// DeployWithWallet options
// ---------------------------------------------------------------------------

/// Options for deploying a contract via a BRC-100 wallet.
#[derive(Debug, Clone)]
pub struct DeployWithWalletOptions {
    /// Satoshis to lock in the contract output (default: 1).
    pub satoshis: Option<i64>,
    /// Human-readable description for the wallet action.
    pub description: Option<String>,
    /// Builtins the caller accepts despite the compiler not claiming they are
    /// sound (R-062). Required — naming each one — when the artifact declares
    /// `unsound_primitives`; ignored otherwise. Same mechanism and same error
    /// as `DeployOptions::acknowledge_unsound` on the ordinary deploy path.
    pub acknowledge_unsound: Vec<String>,
}

impl Default for DeployWithWalletOptions {
    fn default() -> Self {
        DeployWithWalletOptions {
            satoshis: None,
            description: None,
            acknowledge_unsound: Vec::new(),
        }
    }
}

/// Deploy a contract using a BRC-100 wallet.
///
/// Creates a wallet action with the contract's locking script as the output.
/// Returns the (txid, output_index) of the deployed contract.
///
/// This is a standalone function rather than a method on RunarContract to avoid
/// generic type parameter complications. The caller should update the contract's
/// UTXO tracking after deployment.
///
/// R-062: takes the `artifact` — not just its name — because this is a funding
/// path, and a funding path has to be able to read `unsound_primitives` before
/// it asks a wallet for coins. `locking_script` stays separate: it is the built
/// script, with constructor args spliced in, which is not `artifact.script`.
pub fn deploy_with_wallet<W: WalletClient>(
    wallet: &W,
    basket: &str,
    locking_script: &str,
    artifact: &RunarArtifact,
    options: Option<&DeployWithWalletOptions>,
) -> Result<(String, usize), String> {
    let contract_name = artifact.contract_name.as_str();
    let context = format!("{contract_name}.deploy_with_wallet");

    // DoS-bound: reject pathological scripts BEFORE involving the wallet.
    // `deploy` has run this since it was added; the wallet path never did.
    assert_script_hex_under_limit(locking_script, MAX_SCRIPT_BYTES, &context)?;

    // R-062: the wallet is a SECOND funding path, and it must make the same
    // decision `deploy` makes — refuse to fund a script reaching a builtin the
    // compiler does not claim is sound unless the caller says so here. Before
    // `create_action`, so no wallet is ever asked for the coins.
    assert_unsound_primitives_acknowledged(
        artifact,
        options.map(|o| o.acknowledge_unsound.as_slice()).unwrap_or(&[]),
        &context,
    )?;

    let satoshis = options
        .and_then(|o| o.satoshis)
        .unwrap_or(1);
    let description = options
        .and_then(|o| o.description.clone())
        .unwrap_or_else(|| "Runar contract deployment".to_string());

    let result = wallet.create_action(
        &description,
        &[WalletActionOutput {
            locking_script: locking_script.to_string(),
            satoshis,
            output_description: format!("Deploy {}", contract_name),
            basket: Some(basket.to_string()),
            tags: None,
        }],
    )?;

    let txid = result.txid;
    // Output index defaults to 0 (the wallet places our output first).
    let output_index = 0;

    Ok((txid, output_index))
}

// ---------------------------------------------------------------------------
// Sighash constant + sha256d (the BIP-143 builder itself lives in oppushtx.rs, F-137)
// ---------------------------------------------------------------------------

const SIGHASH_ALL_FORKID: u32 = 0x41;

fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

// ---------------------------------------------------------------------------
// Minimal raw transaction parser
// ---------------------------------------------------------------------------

struct ParsedInput {
    prev_txid_bytes: [u8; 32],
    prev_output_index: u32,
    script: Vec<u8>,
    sequence: u32,
}

struct ParsedOutput {
    satoshis: u64,
    script: Vec<u8>,
}

struct ParsedTx {
    version: u32,
    inputs: Vec<ParsedInput>,
    outputs: Vec<ParsedOutput>,
    locktime: u32,
}

fn parse_raw_tx(bytes: &[u8]) -> Result<ParsedTx, String> {
    let mut offset = 0;

    let read = |offset: &mut usize, n: usize| -> Result<&[u8], String> {
        if *offset + n > bytes.len() {
            return Err("WalletSigner: transaction hex too short".to_string());
        }
        let slice = &bytes[*offset..*offset + n];
        *offset += n;
        Ok(slice)
    };

    let read_u32_le = |offset: &mut usize| -> Result<u32, String> {
        let b = read(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };

    let read_u64_le = |offset: &mut usize| -> Result<u64, String> {
        let b = read(offset, 8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    };

    let read_var_int = |offset: &mut usize| -> Result<u64, String> {
        let first = read(offset, 1)?[0];
        match first {
            0..=0xfc => Ok(first as u64),
            0xfd => {
                let b = read(offset, 2)?;
                Ok(u16::from_le_bytes([b[0], b[1]]) as u64)
            }
            0xfe => {
                let b = read(offset, 4)?;
                Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
            }
            0xff => {
                let b = read(offset, 8)?;
                Ok(u64::from_le_bytes([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]))
            }
        }
    };

    let version = read_u32_le(&mut offset)?;

    let input_count = read_var_int(&mut offset)?;
    let mut inputs = Vec::new();
    for _ in 0..input_count {
        let txid_slice = read(&mut offset, 32)?;
        let mut prev_txid_bytes = [0u8; 32];
        prev_txid_bytes.copy_from_slice(txid_slice);
        let prev_output_index = read_u32_le(&mut offset)?;
        let script_len = read_var_int(&mut offset)?;
        let script = read(&mut offset, script_len as usize)?.to_vec();
        let sequence = read_u32_le(&mut offset)?;
        inputs.push(ParsedInput {
            prev_txid_bytes,
            prev_output_index,
            script,
            sequence,
        });
    }

    let output_count = read_var_int(&mut offset)?;
    let mut outputs = Vec::new();
    for _ in 0..output_count {
        let satoshis = read_u64_le(&mut offset)?;
        let script_len = read_var_int(&mut offset)?;
        let script = read(&mut offset, script_len as usize)?.to_vec();
        outputs.push(ParsedOutput { satoshis, script });
    }

    let locktime = read_u32_le(&mut offset)?;

    Ok(ParsedTx {
        version,
        inputs,
        outputs,
        locktime,
    })
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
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

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Compute the txid (double SHA-256 of raw tx, reversed) from raw tx bytes.
/// ARC txStatus values returned with HTTP 200 for a transaction ARC did not
/// accept. Mirrors @bsv/sdk's ARC broadcaster; any status or extraInfo
/// containing ORPHAN (e.g. SEEN_IN_ORPHAN_MEMPOOL) is also a failure.
const ARC_REJECTED_TX_STATUSES: [&str; 5] = [
    "DOUBLE_SPEND_ATTEMPTED", "REJECTED", "INVALID", "MALFORMED", "MINED_IN_STALE_BLOCK",
];

/// Validate a 2xx ARC `/v1/tx` body (F-042). Returns ARC's txid only when ARC
/// accepted the transaction and that txid is `local_txid`.
fn check_arc_accepted(body: &str, local_txid: &str) -> Result<String, String> {
    let json: Value = serde_json::from_str(body)
        .ok()
        .filter(|v: &Value| v.is_object())
        .ok_or_else(|| format!("WalletProvider broadcast: ARC returned a non-JSON body: {}", body))?;
    let text = |k: &str| json.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if let Some(code) = json.get("status").and_then(|v| v.as_f64()) {
        if !(200.0..=299.0).contains(&code) {
            return Err(format!(
                "WalletProvider broadcast: ARC broadcast failed (status {}): {}",
                code,
                format!("{} {}", text("title"), text("detail")).trim()
            ));
        }
    }
    let tx_status = text("txStatus");
    let extra_info = text("extraInfo");
    let st = tx_status.to_ascii_uppercase();
    if ARC_REJECTED_TX_STATUSES.contains(&st.as_str())
        || st.contains("ORPHAN")
        || extra_info.to_ascii_uppercase().contains("ORPHAN")
    {
        return Err(format!(
            "WalletProvider broadcast: ARC did not accept the transaction (txStatus {}): {}",
            tx_status, extra_info
        ));
    }
    let arc_txid = text("txid");
    if arc_txid.is_empty() {
        return Err(format!("WalletProvider broadcast: ARC response carries no txid: {}", body));
    }
    if arc_txid.to_ascii_lowercase() != local_txid {
        return Err(format!(
            "WalletProvider broadcast: ARC reported txid {} but the transaction sent has txid {}",
            arc_txid, local_txid
        ));
    }
    Ok(local_txid.to_string())
}

fn compute_txid(raw_bytes: &[u8]) -> String {
    let hash = sha256d(raw_bytes);
    // txid is displayed in reversed byte order
    let mut reversed = hash;
    reversed.reverse();
    bytes_to_hex(&reversed)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // -----------------------------------------------------------------------
    // MockWalletClient
    // -----------------------------------------------------------------------

    /// A mock WalletClient for testing.
    struct MockWalletClient {
        public_key: String,
        signature: Vec<u8>,
        outputs: RefCell<Vec<WalletOutput>>,
        actions: RefCell<Vec<String>>,
    }

    impl MockWalletClient {
        fn new() -> Self {
            // Use a known test public key (generator point, compressed)
            MockWalletClient {
                public_key: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".to_string(),
                // Minimal DER-encoded signature (mock): 30 + len + 02 + r_len + r + 02 + s_len + s
                signature: vec![
                    0x30, 0x44, // SEQUENCE, 68 bytes
                    0x02, 0x20, // INTEGER, 32 bytes (r)
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                    0x02, 0x20, // INTEGER, 32 bytes (s)
                    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
                    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
                    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
                    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
                ],
                outputs: RefCell::new(Vec::new()),
                actions: RefCell::new(Vec::new()),
            }
        }

        fn add_output(&self, outpoint: &str, satoshis: i64, script: &str) {
            self.outputs.borrow_mut().push(WalletOutput {
                outpoint: outpoint.to_string(),
                satoshis,
                locking_script: Some(script.to_string()),
                spendable: true,
            });
        }
    }

    impl WalletClient for MockWalletClient {
        fn get_public_key(
            &self,
            _protocol_id: &(u32, &str),
            _key_id: &str,
        ) -> Result<String, String> {
            Ok(self.public_key.clone())
        }

        fn create_signature(
            &self,
            _hash_to_sign: &[u8],
            _protocol_id: &(u32, &str),
            _key_id: &str,
        ) -> Result<Vec<u8>, String> {
            Ok(self.signature.clone())
        }

        fn create_action(
            &self,
            description: &str,
            outputs: &[WalletActionOutput],
        ) -> Result<WalletActionResult, String> {
            self.actions.borrow_mut().push(description.to_string());
            let mock_txid = format!("{:0>64}", format!("action{}", self.actions.borrow().len()));
            // Verify outputs were passed
            assert!(!outputs.is_empty(), "create_action should have at least one output");
            Ok(WalletActionResult {
                txid: mock_txid,
                tx: None,
            })
        }

        fn list_outputs(
            &self,
            _basket: &str,
            _tags: &[&str],
            _limit: usize,
        ) -> Result<Vec<WalletOutput>, String> {
            Ok(self.outputs.borrow().clone())
        }
    }

    // -----------------------------------------------------------------------
    // WalletSigner tests
    // -----------------------------------------------------------------------

    #[test]
    fn wallet_signer_get_public_key() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());
        let pk = signer.get_public_key().unwrap();
        assert_eq!(pk.len(), 66);
        assert!(pk.starts_with("02") || pk.starts_with("03"));
    }

    #[test]
    fn wallet_signer_get_address() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());
        let addr = signer.get_address().unwrap();
        // F-146: Signer::get_address is the Base58Check P2PKH address, the same
        // mainnet address LocalSigner gives for the same key (the mock's key is
        // G = private key 1). It used to be the raw 40-hex hash160, which an
        // address-keyed provider never matches. Proves equality with LocalSigner
        // and the hash160 round-trip; does not prove a live provider lookup.
        let local = super::super::signer::LocalSigner::new(&format!("{}01", "00".repeat(31))).unwrap();
        assert_eq!(addr, local.get_address().unwrap());
        assert_eq!(addr, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH");
        assert_eq!(
            build_p2pkh_script(&addr),
            "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
        );
    }

    // F-040: WalletSigner computes the BIP-143 digest locally, so an empty
    // subscript must be refused before the wallet is asked to sign.
    #[test]
    fn f040_wallet_signer_refuses_empty_subscript() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());
        let tx_hex = format!(
            "0100000001{}0000000000ffffffff015000000000000000015100000000",
            "00".repeat(32)
        );
        let err = signer
            .sign(&tx_hex, 0, "", 1000, None)
            .expect_err("WalletSigner.sign with an empty subscript must fail");
        assert!(err.contains("empty subscript"), "error: {}", err);
    }

    #[test]
    fn wallet_signer_sign_returns_hex_with_sighash_byte() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());

        // Build a minimal transaction for signing
        let tx_hex = format!(
            "01000000\
             01\
             {}\
             00000000\
             00\
             ffffffff\
             01\
             5000000000000000\
             01\
             51\
             00000000",
            "00".repeat(32)
        );

        let sig = signer.sign(&tx_hex, 0, "51", 100, None).unwrap();
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
        // Should end with sighash byte 0x41
        assert!(
            sig.ends_with("41"),
            "signature should end with sighash byte 41, got: {}",
            sig
        );
    }

    #[test]
    fn wallet_signer_sign_starts_with_der_prefix() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());

        let tx_hex = format!(
            "01000000\
             01\
             {}\
             00000000\
             00\
             ffffffff\
             01\
             5000000000000000\
             01\
             51\
             00000000",
            "00".repeat(32)
        );

        let sig = signer.sign(&tx_hex, 0, "51", 100, None).unwrap();
        assert!(
            sig.starts_with("30"),
            "signature should start with DER prefix 30, got: {}",
            sig
        );
    }

    #[test]
    fn wallet_signer_sign_hash_returns_der() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());

        let fake_hash = [0u8; 32];
        let sig = signer.sign_hash(&fake_hash).unwrap();
        assert!(sig.starts_with("30"));
        // sign_hash does NOT append sighash byte
        assert!(!sig.ends_with("41"));
    }

    #[test]
    fn wallet_signer_sign_rejects_out_of_range_input() {
        let wallet = MockWalletClient::new();
        let signer = WalletSigner::new(wallet, (2, "test".to_string()), "1".to_string());

        let tx_hex = format!(
            "01000000\
             01\
             {}\
             00000000\
             00\
             ffffffff\
             01\
             5000000000000000\
             01\
             51\
             00000000",
            "00".repeat(32)
        );

        let result = signer.sign(&tx_hex, 5, "51", 100, None);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("out of range"));
    }

    // -----------------------------------------------------------------------
    // WalletProvider tests
    // -----------------------------------------------------------------------

    #[test]
    fn wallet_provider_get_network() {
        let wallet = MockWalletClient::new();
        let provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );
        assert_eq!(provider.get_network(), "mainnet");
    }

    // R-179 (CL-BUG-072): arc_url and network were defaulted independently, so
    // a provider configured for testnet reported get_network() == "testnet" and
    // broadcast every transaction to the MAINNET ARC. The default is now BSV
    // Broadcaster, which has one endpoint per network, so the default follows
    // the network.
    fn provider_for(network: Option<&str>, arc_url: Option<&str>) -> WalletProvider<MockWalletClient> {
        WalletProvider::new(
            MockWalletClient::new(),
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None,
            arc_url.map(str::to_string),
            None,
            network.map(str::to_string),
            None,
        )
    }

    #[test]
    fn r179_default_endpoint_follows_network() {
        for (network, url) in [
            (None, "https://arcade-us-1.bsvblockchain.tech/tx"),
            (Some("mainnet"), "https://arcade-us-1.bsvblockchain.tech/tx"),
            (Some("testnet"), "https://arcade-v2-testnet-us-1.bsvblockchain.tech/tx"),
        ] {
            let provider = provider_for(network, None);
            assert_eq!(provider.arc_url, None);
            assert_eq!(provider.broadcast_url, url, "network {:?}", network);
        }
    }

    #[test]
    fn r179_explicit_arc_url_keeps_the_arc_path() {
        let provider = provider_for(Some("testnet"), Some("https://arc.testnet.example"));
        assert_eq!(provider.get_network(), "testnet");
        assert_eq!(provider.broadcast_url, "https://arc.testnet.example/v1/tx");
    }

    #[test]
    fn r179_network_without_a_default_refuses_to_broadcast() {
        let mut provider = provider_for(Some("regtest"), None);
        assert_eq!(provider.broadcast_url, "");
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let err = provider.broadcast(&tx).unwrap_err();
        assert!(err.contains("regtest"), "the refusal must name the network, got: {}", err);
    }

    #[test]
    fn wallet_provider_get_fee_rate() {
        let wallet = MockWalletClient::new();
        let provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, Some(200),
        );
        assert_eq!(provider.get_fee_rate().unwrap(), 200);
    }

    #[test]
    fn wallet_provider_default_fee_rate() {
        let wallet = MockWalletClient::new();
        let provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );
        assert_eq!(provider.get_fee_rate().unwrap(), 100);
    }

    #[test]
    fn wallet_provider_cache_tx() {
        let wallet = MockWalletClient::new();
        let mut provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        let txid = "aa".repeat(32);
        let raw_hex = "deadbeef";
        provider.cache_tx(&txid, raw_hex);

        let raw = provider.get_raw_transaction(&txid).unwrap();
        assert_eq!(raw, raw_hex);
    }

    #[test]
    fn wallet_provider_get_raw_transaction_not_found() {
        let wallet = MockWalletClient::new();
        let provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        let result = provider.get_raw_transaction(&"ff".repeat(32));
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("not in cache"));
    }

    #[test]
    fn wallet_provider_get_utxos_filters_by_script() {
        let wallet = MockWalletClient::new();
        let pub_key = wallet.public_key.clone();
        let expected_script = build_p2pkh_script(&pub_key);

        // Add matching and non-matching outputs
        wallet.add_output(
            &format!("{}.0", "aa".repeat(32)),
            50_000,
            &expected_script,
        );
        wallet.add_output(
            &format!("{}.1", "bb".repeat(32)),
            30_000,
            "76a914ffffffffffffffffffffffffffffffffffffffff88ac",
        );

        let mut provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        // Prime the pub key cache
        provider.get_derived_pub_key().unwrap();

        let utxos = provider.get_utxos("ignored").unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].satoshis, 50_000);
        assert_eq!(utxos[0].txid, "aa".repeat(32));
        assert_eq!(utxos[0].output_index, 0);
    }

    // N-043: an output with an empty / absent locking script is dropped
    // (fail-closed, the TS reference policy).
    // PROVES: only the output carrying the signer's P2PKH script is returned.
    // DOES NOT PROVE: behaviour against a real BRC-100 wallet.
    #[test]
    fn wallet_provider_get_utxos_drops_empty_locking_script() {
        let wallet = MockWalletClient::new();
        let pub_key = wallet.public_key.clone();
        let expected_script = build_p2pkh_script(&pub_key);
        wallet.add_output(&format!("{}.0", "aa".repeat(32)), 50_000, &expected_script);
        wallet.add_output(&format!("{}.1", "bb".repeat(32)), 30_000, "");
        wallet.outputs.borrow_mut().push(WalletOutput {
            outpoint: format!("{}.2", "cc".repeat(32)),
            satoshis: 20_000,
            locking_script: None,
            spendable: true,
        });

        let mut provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );
        provider.get_derived_pub_key().unwrap();

        let utxos = provider.get_utxos("ignored").unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].satoshis, 50_000);
    }

    #[test]
    fn wallet_provider_ensure_funding_creates_action_when_insufficient() {
        let wallet = MockWalletClient::new();
        let pub_key = wallet.public_key.clone();
        let expected_script = build_p2pkh_script(&pub_key);

        // Add one small UTXO
        wallet.add_output(
            &format!("{}.0", "aa".repeat(32)),
            10_000,
            &expected_script,
        );

        let mut provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        // Request more than available
        provider.ensure_funding(50_000).unwrap();

        // Verify a create_action was called
        assert_eq!(provider.wallet.actions.borrow().len(), 1);
        assert_eq!(
            provider.wallet.actions.borrow()[0],
            "Runar contract funding"
        );
    }

    #[test]
    fn wallet_provider_ensure_funding_skips_when_sufficient() {
        let wallet = MockWalletClient::new();
        let pub_key = wallet.public_key.clone();
        let expected_script = build_p2pkh_script(&pub_key);

        // Add a large UTXO
        wallet.add_output(
            &format!("{}.0", "aa".repeat(32)),
            100_000,
            &expected_script,
        );

        let mut provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        // Request less than available
        provider.ensure_funding(50_000).unwrap();

        // No create_action should have been called
        assert_eq!(provider.wallet.actions.borrow().len(), 0);
    }

    #[test]
    fn wallet_provider_get_contract_utxo_returns_none() {
        let wallet = MockWalletClient::new();
        let provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );
        let result = provider.get_contract_utxo("somehash").unwrap();
        assert!(result.is_none());
    }

    // -----------------------------------------------------------------------
    // deploy_with_wallet tests
    // -----------------------------------------------------------------------

    /// Minimal artifact with no unsound primitives (R-062 control shape).
    fn test_artifact(name: &str) -> RunarArtifact {
        use super::super::types::{Abi, AbiConstructor};
        RunarArtifact {
            version: "runar-v0.1.0".to_string(),
            contract_name: name.to_string(),
            parent_class: None,
            abi: Abi { constructor: AbiConstructor { params: vec![] }, methods: vec![] },
            script: "51".to_string(),
            asm: None,
            state_fields: None,
            constructor_slots: None,
            code_sep_index_slots: None,
            code_part_len_slots: None,
            code_separator_index: None,
            code_separator_indices: None,
            anf: None,
            unsound_primitives: None,
            pq_pub_key_params: None,
            lean_certificate: None,
        }
    }

    #[test]
    fn deploy_with_wallet_creates_action() {
        let wallet = MockWalletClient::new();
        let (txid, output_index) = deploy_with_wallet(
            &wallet,
            "my-basket",
            "76a91400000000000000000000000000000000000000008888ac",
            &test_artifact("TestContract"),
            None,
        )
        .unwrap();

        assert_eq!(txid.len(), 64);
        assert_eq!(output_index, 0);
        assert_eq!(wallet.actions.borrow().len(), 1);
        assert_eq!(
            wallet.actions.borrow()[0],
            "Runar contract deployment"
        );
    }

    #[test]
    fn deploy_with_wallet_custom_options() {
        let wallet = MockWalletClient::new();
        let opts = DeployWithWalletOptions {
            satoshis: Some(5000),
            description: Some("My custom deploy".to_string()),
            acknowledge_unsound: Vec::new(),
        };
        let (txid, _) = deploy_with_wallet(
            &wallet,
            "my-basket",
            "51",
            &test_artifact("MyContract"),
            Some(&opts),
        )
        .unwrap();

        assert!(!txid.is_empty());
        assert_eq!(wallet.actions.borrow().len(), 1);
        assert_eq!(wallet.actions.borrow()[0], "My custom deploy");
    }

    // -----------------------------------------------------------------------
    // Hex helper tests
    // -----------------------------------------------------------------------

    #[test]
    fn compute_txid_produces_64_hex_chars() {
        let fake_tx = vec![0u8; 100];
        let txid = compute_txid(&fake_tx);
        assert_eq!(txid.len(), 64);
        assert!(txid.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn wallet_provider_get_transaction_from_cache() {
        let wallet = MockWalletClient::new();
        let mut provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        let txid = "cc".repeat(32);
        provider.cache_tx(&txid, "01000000deadbeef");
        let tx = provider.get_transaction(&txid).unwrap();
        assert_eq!(tx.txid, txid);
        assert_eq!(tx.raw.as_deref(), Some("01000000deadbeef"));
    }

    #[test]
    fn wallet_provider_get_transaction_fallback() {
        let wallet = MockWalletClient::new();
        let provider = WalletProvider::new(
            wallet,
            (2, "test".to_string()),
            "1".to_string(),
            "my-basket".to_string(),
            None, None, None, None, None,
        );

        let txid = "dd".repeat(32);
        let tx = provider.get_transaction(&txid).unwrap();
        assert_eq!(tx.txid, txid);
        assert!(tx.raw.is_none());
    }

    // -----------------------------------------------------------------------
    // #104 — WalletProvider broadcast/get_transaction fixes
    // -----------------------------------------------------------------------

    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    /// A minimal, self-consistent raw tx: 1 input, 1 output (value 1000 sats),
    /// scriptSig = 0x51, scriptPubKey = 0x51.
    fn minimal_raw_tx_hex() -> String {
        [
            "01000000",              // version = 1
            "01",                    // vin count
            &"11".repeat(32),        // prevout txid (wire order)
            "00000000",              // prevout index = 0
            "0151",                  // scriptSig len=1, byte 0x51
            "ffffffff",              // sequence
            "01",                    // vout count
            "e803000000000000",      // value = 1000
            "0151",                  // scriptPubKey len=1, byte 0x51
            "00000000",              // locktime
        ]
        .concat()
    }

    fn provider_with_arc(arc_url: String) -> WalletProvider<MockWalletClient> {
        WalletProvider::new(
            MockWalletClient::new(),
            (2, "test".to_string()),
            "1".to_string(),
            "b".to_string(),
            None,
            Some(arc_url),
            None,
            None,
            None,
        )
    }

    /// One-shot mock ARC server: replies once with `status_line` (e.g.
    /// "461 Preimage Mismatch") and `body`, then closes. Returns its base URL.
    ///
    /// The mock fully drains the client's request (headers + the Content-Length
    /// body) BEFORE responding. ureq writes the whole request before reading the
    /// response, so consuming it first guarantees the client has finished
    /// writing — without this, closing the socket mid-write races the client and
    /// makes the test flaky (partial-read / connection-reset).
    fn spawn_mock_arc(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                // Read until we have the full headers and Content-Length body.
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 1024];
                let mut header_end: Option<usize> = None;
                let mut content_length: usize = 0;
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    let headers = String::from_utf8_lossy(&buf[..pos]);
                                    for line in headers.lines() {
                                        let lower = line.to_ascii_lowercase();
                                        if let Some(v) = lower.strip_prefix("content-length:") {
                                            content_length = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                            if let Some(he) = header_end {
                                if buf.len() >= he + content_length {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status_line,
                    body.len(),
                    body,
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        format!("http://{}", addr)
    }

    /// N-040: a mock ARC that accepts the TCP connection, fully drains the
    /// client's request, then never writes a response — simulating a hung
    /// ARC deployment. Returns its base URL. The server thread sleeps for a
    /// few seconds (long enough to outlast any short client-side timeout
    /// under test) and is never joined; the client is expected to time out
    /// and move on well before that.
    fn spawn_hanging_mock_arc() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 1024];
                let mut header_end: Option<usize> = None;
                let mut content_length: usize = 0;
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    let headers = String::from_utf8_lossy(&buf[..pos]);
                                    for line in headers.lines() {
                                        let lower = line.to_ascii_lowercase();
                                        if let Some(v) = lower.strip_prefix("content-length:") {
                                            content_length = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                            if let Some(he) = header_end {
                                if buf.len() >= he + content_length {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                // Request fully drained; now just hold the connection open
                // without responding, like a hung ARC deployment.
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
        });
        format!("http://{}", addr)
    }

    /// Bind an ephemeral port then drop the listener so any connect is refused
    /// — a deterministic, offline "ARC unreachable" URL.
    fn dead_arc_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{}", addr)
    }

    #[test]
    fn r1_broadcast_returns_err_on_network_failure() {
        let mut provider = provider_with_arc(dead_arc_url());
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let result = provider.broadcast(&tx);
        assert!(
            result.is_err(),
            "R1: broadcast must return Err on connection refused, got {:?}",
            result
        );
    }

    #[test]
    fn r1_broadcast_returns_err_on_http_non2xx() {
        let mut provider = provider_with_arc(spawn_mock_arc("461 Preimage Mismatch", "{}"));
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let result = provider.broadcast(&tx);
        assert!(
            result.is_err(),
            "R1: broadcast must return Err on ARC HTTP 461, got {:?}",
            result
        );
        let msg = result.unwrap_err();
        assert!(msg.contains("461"), "R1: Err should surface the HTTP status, got: {}", msg);
    }

    #[test]
    fn r1_broadcast_returns_arc_txid_on_2xx() {
        // Locks the happy path: a 2xx with a txid body still returns Ok(txid).
        // F-042: the body must echo THIS transaction's txid (a foreign one is
        // now refused — see f042_broadcast_err_on_200_foreign_txid).
        let arc_txid = f042_local_txid();
        // body is 'static: use a leaked string so the closure can capture it.
        let body: &'static str = Box::leak(format!("{{\"txid\":\"{}\"}}", arc_txid).into_boxed_str());
        let mut provider = provider_with_arc(spawn_mock_arc("200 OK", body));
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let result = provider.broadcast(&tx);
        assert_eq!(result.unwrap(), arc_txid, "R1: 2xx with txid body must return that txid");
    }

    #[test]
    fn default_broadcast_accepts_a_bsv_broadcaster_202() {
        // F-042 applies to BSV Broadcaster too: the body must echo THIS tx's txid.
        let txid = f042_local_txid();
        let body: &'static str = Box::leak(
            format!("{{\"txid\":\"{}\",\"status\":202,\"txStatus\":\"RECEIVED\"}}", txid)
                .into_boxed_str(),
        );
        let mut provider = provider_for(Some("testnet"), None);
        provider.broadcast_url = format!("{}/tx", spawn_mock_arc("202 Accepted", body));
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        assert_eq!(provider.broadcast(&tx).unwrap(), txid);
    }

    #[test]
    fn broadcast_errors_name_the_service() {
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();

        let mut default = provider_for(Some("testnet"), None);
        default.broadcast_url = format!("{}/tx", spawn_mock_arc("400 Bad Request", "{}"));
        let msg = default.broadcast(&tx).unwrap_err();
        assert!(msg.contains("BSV Broadcaster HTTP 400"), "got: {}", msg);

        let mut arc = provider_with_arc(spawn_mock_arc("400 Bad Request", "{}"));
        let msg = arc.broadcast(&tx).unwrap_err();
        assert!(msg.contains("ARC HTTP 400"), "got: {}", msg);
    }

    #[test]
    fn r2_get_transaction_populates_inputs_and_outputs_from_cache() {
        let mut provider = provider_with_arc(dead_arc_url());
        let raw = minimal_raw_tx_hex();
        let txid = "ab".repeat(32);
        provider.cache_tx(&txid, &raw);

        let tx = provider.get_transaction(&txid).unwrap();
        assert_eq!(tx.raw.as_deref(), Some(raw.as_str()), "raw must still be returned");
        assert_eq!(tx.inputs.len(), 1, "R2: get_transaction must populate inputs from cached bytes");
        assert_eq!(tx.outputs.len(), 1, "R2: get_transaction must populate outputs from cached bytes");
        assert_eq!(tx.outputs[0].satoshis, 1000);
        assert_eq!(tx.outputs[0].script, "51");
        assert_eq!(tx.inputs[0].output_index, 0);
        assert_eq!(tx.inputs[0].sequence, 0xffff_ffff);
        assert_eq!(tx.inputs[0].script, "51");
    }

    #[test]
    fn r2_get_transaction_unparseable_cache_still_returns_raw() {
        // Best-effort: garbage cached hex is not fatal — raw preserved,
        // inputs/outputs empty (same shape the pre-existing from_cache test needs).
        let mut provider = provider_with_arc(dead_arc_url());
        let txid = "cd".repeat(32);
        provider.cache_tx(&txid, "01000000deadbeef");
        let tx = provider.get_transaction(&txid).unwrap();
        assert_eq!(tx.raw.as_deref(), Some("01000000deadbeef"));
        assert!(tx.inputs.is_empty());
        assert!(tx.outputs.is_empty());
    }

    // -----------------------------------------------------------------------
    // F-042 — the ARC path must fail closed on every non-acceptance
    // -----------------------------------------------------------------------
    //
    // Before F-042, a 2xx returned whatever txid the body carried (or the local
    // txid when it carried none) without reading ARC's txStatus, so a 200 whose
    // txStatus was REJECTED / DOUBLE_SPEND_ATTEMPTED / SEEN_IN_ORPHAN_MEMPOOL, or
    // which carried an ARC error `status`, was reported as broadcast and cached.
    //
    // PROVES: against a one-shot local HTTP server standing in for ARC,
    // broadcast returns Err on a 500, a 4xx with an ARC error body, each
    // rejecting txStatus, a 200 with an error `status` field, a 200 with no
    // txid, a 200 whose txid is another transaction's, a connection dropped
    // without a response, and a refused connection — and caches nothing then.
    // DOES NOT PROVE: behaviour against the live ARC service; the complete set of
    // txStatus values a deployment may emit (the list mirrors @bsv/sdk's ARC
    // broadcaster); or a true read timeout (the ureq call sets none, so a hung
    // ARC blocks rather than fails open).

    fn f042_local_txid() -> String {
        compute_txid(&hex_to_bytes(&minimal_raw_tx_hex()).unwrap())
    }

    fn f042_expect_rejected(arc_url: String, want: &[&str]) {
        let mut provider = provider_with_arc(arc_url);
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let result = provider.broadcast(&tx);
        let msg = match result {
            Ok(txid) => panic!("F-042: broadcast must fail, returned txid {}", txid),
            Err(e) => e,
        };
        for w in want {
            assert!(msg.contains(w), "F-042: error {:?} does not mention {:?}", msg, w);
        }
        assert!(
            provider.tx_cache.is_empty(),
            "F-042: a transaction ARC did not accept must not be cached as broadcast"
        );
    }

    fn f042_leak(s: String) -> &'static str {
        Box::leak(s.into_boxed_str())
    }

    #[test]
    fn f042_broadcast_err_on_http_500() {
        f042_expect_rejected(spawn_mock_arc("500 Internal Server Error", "{\"detail\":\"boom\"}"), &["500", "boom"]);
    }

    #[test]
    fn f042_broadcast_err_on_4xx_error_body() {
        let body = "{\"type\":\"https://bitcoin-sv.github.io/arc/#/errors?id=_461\",\"title\":\"Malformed transaction\",\"status\":461,\"detail\":\"Transaction is malformed\"}";
        f042_expect_rejected(spawn_mock_arc("461 Malformed", body), &["461", "Malformed"]);
    }

    #[test]
    fn f042_broadcast_err_on_200_rejected_tx_status() {
        for st in ["REJECTED", "DOUBLE_SPEND_ATTEMPTED", "SEEN_IN_ORPHAN_MEMPOOL"] {
            let body = f042_leak(format!(
                "{{\"txid\":\"{}\",\"txStatus\":\"{}\",\"extraInfo\":\"nope\",\"status\":200}}",
                f042_local_txid(), st
            ));
            f042_expect_rejected(spawn_mock_arc("200 OK", body), &[st]);
        }
    }

    #[test]
    fn f042_broadcast_err_on_200_error_status_field() {
        let body = f042_leak(format!(
            "{{\"txid\":\"{}\",\"status\":465,\"title\":\"Fee too low\",\"detail\":\"fee too low\"}}",
            f042_local_txid()
        ));
        f042_expect_rejected(spawn_mock_arc("200 OK", body), &["465", "Fee too low"]);
    }

    #[test]
    fn f042_broadcast_err_on_200_without_txid() {
        f042_expect_rejected(spawn_mock_arc("200 OK", "{\"txStatus\":\"SEEN_ON_NETWORK\"}"), &["txid"]);
    }

    #[test]
    fn f042_broadcast_err_on_200_foreign_txid() {
        let foreign = "cc".repeat(32);
        let body = f042_leak(format!("{{\"txid\":\"{}\",\"txStatus\":\"SEEN_ON_NETWORK\"}}", foreign));
        f042_expect_rejected(spawn_mock_arc("200 OK", body), &[&foreign, &f042_local_txid()]);
    }

    #[test]
    fn f042_broadcast_err_on_connection_dropped_without_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });
        f042_expect_rejected(format!("http://{}", addr), &["network error"]);
    }

    #[test]
    fn f042_broadcast_err_on_connection_refused() {
        f042_expect_rejected(dead_arc_url(), &["network error"]);
    }

    // -----------------------------------------------------------------------
    // #107 — WalletProvider injected broadcaster (Shape B: additive, non-breaking)
    // -----------------------------------------------------------------------

    use std::rc::Rc;

    /// A mock Broadcaster that records call count and returns a fixed txid.
    struct MockBroadcaster {
        txid: String,
        calls: Rc<RefCell<u32>>,
    }

    impl Broadcaster for MockBroadcaster {
        fn broadcast(&self, _tx: &BsvTransaction) -> Result<String, String> {
            *self.calls.borrow_mut() += 1;
            Ok(self.txid.clone())
        }
    }

    #[test]
    fn b107_injected_broadcaster_is_used_instead_of_hardcoded_arc() {
        // ARC url is dead: if broadcast fell through to the hardcoded path it
        // would Err. Instead it must delegate to the injected broadcaster and
        // return that broadcaster's txid.
        //
        // N-040: the txid the MockBroadcaster reports must be THIS
        // transaction's actual txid — f042_local_txid() computes it from
        // minimal_raw_tx_hex() the same way broadcast() does internally. It
        // used to be an arbitrary "bb"*32 value, which passed only because
        // broadcast() never checked the injected broadcaster's txid against
        // the transaction it was actually given (see
        // n040_injected_broadcaster_rejects_foreign_txid for that check).
        let calls = Rc::new(RefCell::new(0u32));
        let expected = f042_local_txid();
        let broadcaster = Box::new(MockBroadcaster {
            txid: expected.clone(),
            calls: Rc::clone(&calls),
        });

        let mut provider = provider_with_arc(dead_arc_url()).with_broadcaster(broadcaster);
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let txid = provider.broadcast(&tx).unwrap();

        assert_eq!(
            txid, expected,
            "#107: broadcast must return the injected broadcaster's txid, not the hardcoded ARC path"
        );
        assert_eq!(
            *calls.borrow(),
            1,
            "#107: the injected broadcaster must be called exactly once"
        );
        // The returned txid is cached for subsequent EF parent lookups.
        assert_eq!(
            provider.get_raw_transaction(&expected).unwrap(),
            minimal_raw_tx_hex(),
            "#107: delegated broadcast must still cache the raw tx by txid"
        );
    }

    #[test]
    fn n040_broadcast_times_out_against_a_hung_arc() {
        // N-040: ureq's default Agent has no read timeout ("requests may
        // block forever on reads by default" — ureq 2.12.1 docs). Against a
        // real local server that accepts the connection and never responds,
        // broadcast() must still return (as an Err) well within a short
        // bound, proving `with_arc_timeout` is actually wired into the
        // request rather than relying on ureq's absent default.
        let mut provider = provider_with_arc(spawn_hanging_mock_arc())
            .with_arc_timeout(std::time::Duration::from_millis(200));
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();

        let start = std::time::Instant::now();
        let result = provider.broadcast(&tx);
        let elapsed = start.elapsed();

        assert!(
            result.is_err(),
            "N-040: broadcast against a hung ARC must fail (closed), got {:?}",
            result
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "N-040: broadcast took {:?}, expected it to time out near the configured 200ms",
            elapsed
        );
    }

    #[test]
    fn n040_injected_broadcaster_rejects_foreign_txid() {
        // N-040: an injected broadcaster that reports a txid other than the
        // transaction actually passed to it must not be treated as having
        // broadcast that transaction — same rule as F-042's
        // check_arc_accepted for the hardcoded ARC path.
        let foreign = "bb".repeat(32);
        let calls = Rc::new(RefCell::new(0u32));
        let broadcaster = Box::new(MockBroadcaster {
            txid: foreign.clone(),
            calls: Rc::clone(&calls),
        });

        let mut provider = provider_with_arc(dead_arc_url()).with_broadcaster(broadcaster);
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let result = provider.broadcast(&tx);

        assert!(
            result.is_err(),
            "N-040: a foreign txid from the injected broadcaster must be rejected, got {:?}",
            result
        );
        let msg = result.unwrap_err();
        let local = f042_local_txid();
        assert!(msg.contains(&foreign), "error {:?} does not mention the foreign txid {:?}", msg, foreign);
        assert!(msg.contains(&local), "error {:?} does not mention the local txid {:?}", msg, local);
        assert!(
            provider.get_raw_transaction(&foreign).is_err(),
            "N-040: a rejected broadcast must not cache the raw tx under the foreign txid"
        );
    }

    #[test]
    fn b107_injected_broadcaster_failure_flattens_to_err() {
        struct FailBroadcaster;
        impl Broadcaster for FailBroadcaster {
            fn broadcast(&self, _tx: &BsvTransaction) -> Result<String, String> {
                Err("461 preimage mismatch".to_string())
            }
        }
        let mut provider =
            provider_with_arc(dead_arc_url()).with_broadcaster(Box::new(FailBroadcaster));
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        let result = provider.broadcast(&tx);
        assert!(
            result.is_err(),
            "#107: an injected broadcaster failure must surface as Err (flattened), got {:?}",
            result
        );
        assert!(result.unwrap_err().contains("461"));
    }

    #[test]
    fn b107_no_injection_uses_default_arc_path() {
        // No broadcaster injected → the hardcoded ARC path still runs. Against a
        // live mock ARC returning a known txid, broadcast returns THAT txid —
        // proving the default (existing) behavior is unchanged.
        // F-042: the mock ARC echoes THIS transaction's txid (a foreign one is
        // now refused — see f042_broadcast_err_on_200_foreign_txid).
        let arc_txid = f042_local_txid();
        let body: &'static str =
            Box::leak(format!("{{\"txid\":\"{}\"}}", arc_txid).into_boxed_str());
        let mut provider = provider_with_arc(spawn_mock_arc("200 OK", body));
        let tx = BsvTransaction::from_hex(&minimal_raw_tx_hex()).unwrap();
        assert_eq!(
            provider.broadcast(&tx).unwrap(),
            arc_txid,
            "#107: without an injected broadcaster, the default ARC path must still run"
        );
    }
}
