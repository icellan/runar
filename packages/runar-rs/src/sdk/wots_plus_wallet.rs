//! RFC 8391 WOTS+ hybrid wallet helper (port of
//! `packages/runar-sdk/src/wots-plus-wallet.ts`).
//!
//! Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
//! (`templates/post-quantum-wots-plus-wallet.json`, embedded below). No
//! compiler needed: the compiled artifact ships in the template.
//!
//! ONE-TIME KEYS. Each WOTS+ key (one leaf index) must sign exactly one
//! digest, ever. This helper is stateless and does NOT track used indices:
//! re-signing a spend of the same output after any change (a fee bump, a
//! different change output, a different funding input) produces a new ECDSA
//! signature, so a new digest, and a second WOTS+ signature under the same
//! key. Use a fresh index for every output, record each index once it has
//! signed, and never re-sign a changed transaction with it.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use super::contract::RunarContract;
use super::provider::Provider;
use super::signer::Signer;
use super::types::{CallOptions, RunarArtifact, SdkValue, TransactionData};
use crate::wots_plus::{wots_plus_keygen, wots_plus_sign, WotsPlusKeyPair};

const TEMPLATE_JSON: &str = include_str!("../../templates/post-quantum-wots-plus-wallet.json");
const SIGHASH_ALL_FORKID: u32 = 0x41;
const WOTS_SIG_BYTES: usize = 2144;
const WOTS_PUBKEY_BYTES: usize = 104;

fn to_bytes(hex: &str, len: usize, what: &str) -> Result<Vec<u8>, String> {
    let ok = hex.len() == len * 2 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(format!("{} must be {} bytes of hex, got {} hex chars", what, len, hex.len()));
    }
    Ok((0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect())
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// The wallet template's compiled artifact.
pub fn wots_plus_wallet_template_artifact() -> Result<RunarArtifact, String> {
    let tpl: serde_json::Value =
        serde_json::from_str(TEMPLATE_JSON).map_err(|e| format!("WOTS+ wallet template: {}", e))?;
    serde_json::from_value(tpl["artifact"].clone()).map_err(|e| format!("WOTS+ wallet template artifact: {}", e))
}

/// The 20-byte OTS (type 0) and L-tree (type 1) addresses of leaf `index`:
/// ADRS words 0..4 (layer, tree hi, tree lo, type, index), big-endian.
pub fn wots_plus_addresses(index: u32, layer: u32, tree: u64) -> ([u8; 20], [u8; 20]) {
    let prefix = |typ: u32| {
        let mut a = [0u8; 20];
        a[0..4].copy_from_slice(&layer.to_be_bytes());
        a[4..12].copy_from_slice(&tree.to_be_bytes());
        a[12..16].copy_from_slice(&typ.to_be_bytes());
        a[16..20].copy_from_slice(&index.to_be_bytes());
        a
    };
    (prefix(0), prefix(1))
}

/// One WOTS+ key: the leaf `index` of the XMSS tree (sk_seed, pub_seed). All
/// byte fields are lowercase hex.
#[derive(Debug, Clone)]
pub struct WotsPlusWalletKey {
    pub index: u32,
    pub sk_seed: String,
    pub pub_seed: String,
    pub ots_address: String,
    pub ltree_address: String,
    /// The 104-byte verifyWOTSPlus public key. Pushed when spending.
    pub public_key: String,
    /// sha256(public_key): what the output's locking script commits to.
    pub public_key_hash: String,
}

impl WotsPlusWalletKey {
    /// WOTS+-sign a 32-byte digest (hex); returns the 2144-byte signature
    /// (hex). ONE-TIME: see the module note on WOTS+ keys.
    pub fn sign(&self, digest_hex: &str) -> Result<String, String> {
        let digest = to_bytes(digest_hex, 32, "WOTS+ digest")?;
        let kp = WotsPlusKeyPair {
            sk_seed: to_bytes(&self.sk_seed, 32, "WOTS+ skSeed")?,
            pub_seed: to_bytes(&self.pub_seed, 32, "WOTS+ pubSeed")?,
            ots_address: to_bytes(&self.ots_address, 20, "WOTS+ otsAddress")?,
            ltree_address: Vec::new(),
            pub_key: Vec::new(),
        };
        Ok(to_hex(&wots_plus_sign(&digest, &kp)))
    }
}

/// Derive the WOTS+ key at leaf `index` of the XMSS tree (sk_seed, pub_seed):
/// OTS address type 0 and L-tree address type 1 with that index, layer and
/// tree (pass 0, 0 for a single tree). sk_seed is SECRET; pub_seed is public.
/// Both are 32 bytes of hex.
pub fn wots_plus_wallet_key(
    sk_seed: &str,
    pub_seed: &str,
    index: u32,
    layer: u32,
    tree: u64,
) -> Result<WotsPlusWalletKey, String> {
    let sk = to_bytes(sk_seed, 32, "WOTS+ skSeed")?;
    let ps = to_bytes(pub_seed, 32, "WOTS+ pubSeed")?;
    let (ots, ltree) = wots_plus_addresses(index, layer, tree);
    let kp = wots_plus_keygen(&sk, &ps, &ots, &ltree);
    Ok(WotsPlusWalletKey {
        index,
        sk_seed: sk_seed.to_ascii_lowercase(),
        pub_seed: pub_seed.to_ascii_lowercase(),
        ots_address: to_hex(&ots),
        ltree_address: to_hex(&ltree),
        public_key_hash: to_hex(&Sha256::digest(&kp.pub_key)),
        public_key: to_hex(&kp.pub_key),
    })
}

/// A `RunarContract` for a new wallet output: the template filled with
/// `ecdsa_pub_key_hash` (hash160 of the ECDSA public key, 20 bytes of hex)
/// and `key.public_key_hash`. Deploy it as usual.
pub fn wots_plus_wallet_contract(ecdsa_pub_key_hash: &str, key: &WotsPlusWalletKey) -> Result<RunarContract, String> {
    to_bytes(ecdsa_pub_key_hash, 20, "ecdsaPubKeyHash")?;
    to_bytes(&key.public_key_hash, 32, "WOTS+ publicKeyHash")?;
    Ok(RunarContract::new(
        wots_plus_wallet_template_artifact()?,
        vec![
            SdkValue::Bytes(ecdsa_pub_key_hash.to_ascii_lowercase()),
            SdkValue::Bytes(key.public_key_hash.clone()),
        ],
    ))
}

/// Spend a wallet output. `signer` holds the ECDSA key the output commits to
/// (hash160 of its public key) and is `prepare_call`'s signer, so it also
/// signs any funding inputs unless `options.funding_signer` is set.
/// ECDSA-signs input 0 with SIGHASH_ALL|FORKID, WOTS+-signs sha256(ecdsaSig)
/// with `key`, and broadcasts through `provider`. Spends the key: see
/// ONE-TIME KEYS in the module docs.
pub fn spend_wots_plus_wallet(
    contract: &mut RunarContract,
    key: &WotsPlusWalletKey,
    signer: &dyn Signer,
    provider: &mut dyn Provider,
    options: Option<&CallOptions>,
) -> Result<(String, TransactionData), String> {
    const WHERE: &str = "spend_wots_plus_wallet";
    to_bytes(&key.public_key, WOTS_PUBKEY_BYTES, "WOTS+ publicKey")?;
    let pub_key = signer.get_public_key()?;

    // spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
    // known after the ECDSA one, so it goes in as a same-length placeholder
    // and is supplied to finalize_call_with_late_args as a late argument.
    let prepared = contract.prepare_call(
        "spend",
        &[
            SdkValue::Bytes("00".repeat(WOTS_SIG_BYTES)),
            SdkValue::Bytes(key.public_key.clone()),
            SdkValue::Auto,
            SdkValue::Bytes(pub_key),
        ],
        provider,
        signer,
        options,
    )?;
    // Stateless contract (no OP_CODESEPARATOR): the scriptCode is the whole
    // locking script of the output being spent.
    let utxo = &prepared.contract_utxo;
    let ecdsa_sig = signer.sign(&prepared.tx_hex, 0, &utxo.script, utxo.satoshis, Some(SIGHASH_ALL_FORKID))?;
    let sig_bytes = match to_bytes(&ecdsa_sig, ecdsa_sig.len() / 2, "ECDSA signature") {
        Ok(b) if !b.is_empty() => b,
        _ => return Err(format!("{}: the signer returned a malformed signature", WHERE)),
    };
    let last = sig_bytes[sig_bytes.len() - 1];
    if u32::from(last) != SIGHASH_ALL_FORKID {
        return Err(format!(
            "{}: the signer returned sighash type 0x{:02x}, not SIGHASH_ALL|FORKID (0x41). Any other type \
             leaves outputs or inputs unbound by the ECDSA signature the WOTS+ key signs",
            WHERE, last
        ));
    }
    let wots_sig = key.sign(&to_hex(&Sha256::digest(&sig_bytes)))?;
    contract.finalize_call_with_late_args(
        &prepared,
        &HashMap::from([(2usize, ecdsa_sig)]),
        &HashMap::from([(0usize, wots_sig)]),
        provider,
    )
}
