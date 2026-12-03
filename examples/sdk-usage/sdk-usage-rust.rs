//! Rúnar Rust SDK Usage Examples
//!
//! Compiles, deploys and spends eight representative Rúnar example contracts:
//! P2PKH, Escrow, Counter, FungibleToken, NFT, Auction, OraclePriceFeed and
//! CovenantVault.
//!
//! R-243: this used to say "all 8 Rúnar" contracts. Eight is the right count
//! for the contract examples here; the catalogue is roughly eighty contract
//! directories per tree across nine surfaces. See examples/README.md.
//!
//! It uses two in-tree crates:
//!   - `runar-compiler-rust` -- compiles the .runar.ts sources;
//!   - `runar-lang` (imported as `runar`) -- `runar::sdk` is the deployment
//!     SDK (RunarContract, MockProvider, LocalSigner, ...).
//! The compiler's artifact and the SDK's `RunarArtifact` share one JSON shape,
//! so the compiled artifact crosses over by a serde round-trip (the same
//! pattern as examples/rust/bsv20-token/BSV20Token_test.rs).
//!
//! Every section runs against `MockProvider`, which validates each broadcast
//! by executing the real scripts. Swap in `WhatsOnChainProvider`,
//! `GorillaPoolProvider`, `RPCProvider` or `WalletProvider` for real networks.
//!
//! The pattern, for every contract:
//!   - `RunarContract::new(artifact, ctor_args)`: one `SdkValue` per
//!     constructor parameter, in declaration order.
//!   - `deploy(...)`: the locking script is the compiled code with the
//!     constructor args spliced in at the artifact's `constructorSlots`,
//!     followed (stateful contracts only) by OP_RETURN and the serialized
//!     mutable state. The SDK builds it; never assemble it by hand.
//!   - `call(method, args, ...)`: args are the method's own params in
//!     declaration order. `SdkValue::Auto` for a `Sig` param means "sign with
//!     the signer"; for a stateless contract's `SigHashPreimage` param it
//!     means "compute the BIP-143 preimage". Stateful contracts never take the
//!     preimage / change / continuation params as args -- the SDK supplies
//!     them. The unlocking script pushes the args in declaration order and,
//!     when the contract has more than one public method, the method's index
//!     among the public methods as a final script number.
//!
//! This file is the `sdk_usage_rust` example of the examples/rust crate:
//!   cd examples/rust && cargo run --example sdk_usage_rust
//! `cargo test` in examples/rust compiles it (CI "Rust SDK" job).

use std::collections::HashMap;
use std::path::PathBuf;

use num_bigint::BigUint;
use runar::sdk::script_utils::build_p2pkh_script;
use runar::sdk::{
    CallOptions, DeployOptions, LocalSigner, MockProvider, OutputSpec, RunarArtifact,
    RunarContract, SdkValue, Signer, TerminalOutput, Utxo,
};
use runar_compiler_rust::compile_from_source;

// ============================================================================
// Helpers
// ============================================================================

type R<T> = Result<T, String>;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Compile a contract (path relative to the repo root) into the SDK artifact.
fn compile_contract(rel: &str) -> R<RunarArtifact> {
    let compiled = compile_from_source(&repo_root().join(rel))?;
    let json = serde_json::to_string(&compiled).map_err(|e| e.to_string())?;
    let artifact: RunarArtifact = serde_json::from_str(&json).map_err(|e| e.to_string())?;
    println!("Compiled {}: {} bytes", artifact.contract_name, artifact.script.len() / 2);
    Ok(artifact)
}

// Deterministic test keys -- never use these for real funds.
const ALICE: &str = "0000000000000000000000000000000000000000000000000000000000000a11";
const BOB: &str = "0000000000000000000000000000000000000000000000000000000000000b0b";
const CAROL: &str = "0000000000000000000000000000000000000000000000000000000000000ca1";

fn pub_key(s: &dyn Signer) -> R<String> {
    s.get_public_key()
}

/// Give the signer a spendable P2PKH UTXO in the mock provider. In
/// production the provider looks the wallet's UTXOs up on chain instead.
fn fund(provider: &mut MockProvider, s: &dyn Signer, tag: u32) -> R<()> {
    provider.add_utxo(
        &s.get_address()?,
        Utxo {
            txid: format!("{:064x}", tag),
            output_index: 0,
            satoshis: 1_000_000,
            script: build_p2pkh_script(&pub_key(s)?),
        },
    );
    Ok(())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn deploy(contract: &mut RunarContract, provider: &mut MockProvider, s: &dyn Signer, satoshis: i64) -> R<String> {
    let (txid, _) = contract.deploy(provider, s, &DeployOptions { satoshis, ..Default::default() })?;
    Ok(txid)
}

fn banner(title: &str) {
    println!("\n========================================\n  {}\n========================================", title);
}

// ============================================================================
// 1. P2PKH -- stateless, unlock(sig: Sig, pubKey: PubKey)
// ============================================================================

fn example_p2pkh() -> R<()> {
    banner("1. P2PKH");
    let artifact = compile_contract("examples/ts/p2pkh/P2PKH.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let alice = LocalSigner::new(ALICE)?;
    fund(&mut provider, &alice, 1)?;
    let alice_pk = pub_key(&alice)?;

    // Constructor: (pubKeyHash: Addr) -- hash160 of the public key.
    let pkh = runar::prelude::hash160(&hex_bytes(&alice_pk));
    let mut contract = RunarContract::new(artifact, vec![SdkValue::Bytes(to_hex(&pkh))]);
    deploy(&mut contract, &mut provider, &alice, 10_000)?;

    let (txid, _) = contract.call("unlock", &[SdkValue::Auto, SdkValue::Bytes(alice_pk)], &mut provider, &alice, None)?;
    println!("spent: {}", txid);
    Ok(())
}

fn hex_bytes(h: &str) -> Vec<u8> {
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
}

// ============================================================================
// 2. Escrow -- stateless, two methods with two signatures each:
//      release(sellerSig: Sig, arbiterSig: Sig)
//      refund(buyerSig: Sig, arbiterSig: Sig)
// ============================================================================

fn example_escrow() -> R<()> {
    banner("2. Escrow");
    let artifact = compile_contract("examples/ts/escrow/Escrow.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let buyer = LocalSigner::new(ALICE)?;
    let seller = LocalSigner::new(BOB)?;
    let arbiter = LocalSigner::new(CAROL)?;
    fund(&mut provider, &buyer, 2)?;
    fund(&mut provider, &seller, 3)?;

    // Constructor: (buyer: PubKey, seller: PubKey, arbiter: PubKey)
    let mut escrow = RunarContract::new(artifact, vec![
        SdkValue::Bytes(pub_key(&buyer)?),
        SdkValue::Bytes(pub_key(&seller)?),
        SdkValue::Bytes(pub_key(&arbiter)?),
    ]);
    deploy(&mut escrow, &mut provider, &buyer, 20_000)?;

    // call() signs every Auto Sig with ONE signer. release() needs the seller
    // AND the arbiter: prepare_call builds the tx (funding inputs signed by
    // the seller), each party signs the contract input, finalize_call injects
    // the signatures and broadcasts. Escrow is stateless, so the signatures
    // cover input 0 under the full locking script.
    let locking_script = escrow.get_locking_script();
    let prepared = escrow.prepare_call("release", &[SdkValue::Auto, SdkValue::Auto], &mut provider, &seller, None)?;
    let mut sigs = HashMap::new();
    sigs.insert(prepared.sig_indices[0], seller.sign(&prepared.tx_hex, 0, &locking_script, 20_000, None)?);
    sigs.insert(prepared.sig_indices[1], arbiter.sign(&prepared.tx_hex, 0, &locking_script, 20_000, None)?);
    let (txid, _) = escrow.finalize_call(&prepared, &sigs, &mut provider)?;
    // Unlocking script: <sellerSig> <arbiterSig> <0>; the last push selects
    // the method by its index among the public methods (release=0, refund=1).
    println!("released: {}", txid);
    Ok(())
}

// ============================================================================
// 3. Counter -- stateful: increment(), decrement()
// ============================================================================

fn example_counter() -> R<()> {
    banner("3. Counter (stateful)");
    let artifact = compile_contract("examples/ts/stateful-counter/Counter.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let alice = LocalSigner::new(ALICE)?;
    fund(&mut provider, &alice, 4)?;

    // Constructor: (count: bigint). Locking script = code + OP_RETURN + state.
    let mut counter = RunarContract::new(artifact, vec![SdkValue::Int(0)]);
    deploy(&mut counter, &mut provider, &alice, 5_000)?;

    // No user args: the SDK supplies the BIP-143 preimage (the OP_PUSH_TX
    // signature is derived on-chain from it) and the change params, and works
    // out the next state by interpreting the method.
    counter.call("increment", &[], &mut provider, &alice, None)?;
    println!("after increment: {:?}", counter.state().get("count"));
    counter.call("decrement", &[], &mut provider, &alice, None)?;
    println!("after decrement: {:?}", counter.state().get("count"));
    Ok(())
}

// ============================================================================
// 4. FungibleToken -- stateful, multi-output
//      transfer(sig: Sig, to: PubKey, amount: bigint, outputSatoshis: bigint)
// ============================================================================

fn example_fungible_token() -> R<()> {
    banner("4. FungibleToken");
    let artifact = compile_contract("examples/ts/token-ft/FungibleTokenExample.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let alice = LocalSigner::new(ALICE)?;
    let bob = LocalSigner::new(BOB)?;
    fund(&mut provider, &alice, 5)?;
    let (alice_pk, bob_pk) = (pub_key(&alice)?, pub_key(&bob)?);

    // Constructor: (owner: PubKey, balance: bigint, mergeBalance: bigint,
    //               tokenId: ByteString)
    let mut token = RunarContract::new(artifact, vec![
        SdkValue::Bytes(alice_pk.clone()),
        SdkValue::Int(1000),
        SdkValue::Int(0),
        SdkValue::Bytes(to_hex(b"RUNAR-FT-0001")),
    ]);
    deploy(&mut token, &mut provider, &alice, 1)?;

    // transfer() calls addOutput twice: 300 to Bob, 700 back to Alice. Each
    // continuation output carries its own state, given in output order.
    let state = |owner: &str, balance: i64| -> HashMap<String, SdkValue> {
        HashMap::from([
            ("owner".to_string(), SdkValue::Bytes(owner.to_string())),
            ("balance".to_string(), SdkValue::Int(balance)),
            ("mergeBalance".to_string(), SdkValue::Int(0)),
        ])
    };
    let opts = CallOptions {
        outputs: Some(vec![
            OutputSpec { satoshis: 1, state: state(&bob_pk, 300) },
            OutputSpec { satoshis: 1, state: state(&alice_pk, 700) },
        ]),
        ..Default::default()
    };
    let (txid, _) = token.call(
        "transfer",
        &[SdkValue::Auto, SdkValue::Bytes(bob_pk.clone()), SdkValue::Int(300), SdkValue::Int(1)],
        &mut provider, &alice, Some(&opts),
    )?;
    println!("transfer: {}", txid);
    Ok(())
}

// ============================================================================
// 5. NFT -- stateful
//      transfer(sig: Sig, newOwner: PubKey, outputSatoshis: bigint)
//      burn(sig: Sig)
// ============================================================================

fn example_nft() -> R<()> {
    banner("5. SimpleNFT");
    let artifact = compile_contract("examples/ts/token-nft/NFTExample.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let alice = LocalSigner::new(ALICE)?;
    let bob = LocalSigner::new(BOB)?;
    fund(&mut provider, &alice, 6)?;
    fund(&mut provider, &bob, 7)?;

    // Constructor: (owner: PubKey, tokenId: ByteString, metadata: ByteString)
    let mut nft = RunarContract::new(artifact, vec![
        SdkValue::Bytes(pub_key(&alice)?),
        SdkValue::Bytes(to_hex(b"RUNAR-NFT-0001")),
        SdkValue::Bytes(to_hex(b"ipfs://QmExample")),
    ]);
    deploy(&mut nft, &mut provider, &alice, 1)?;

    nft.call("transfer", &[SdkValue::Auto, SdkValue::Bytes(pub_key(&bob)?), SdkValue::Int(1)], &mut provider, &alice, None)?;
    println!("owner after transfer: {:?}", nft.state().get("owner"));

    // burn has no continuation output: the token is destroyed.
    let (txid, _) = nft.call("burn", &[SdkValue::Auto], &mut provider, &bob, None)?;
    println!("burned: {}", txid);
    Ok(())
}

// ============================================================================
// 6. Auction -- stateful
//      bid(sig: Sig, bidder: PubKey, bidAmount: bigint)
//      close(sig: Sig)
// ============================================================================

fn example_auction() -> R<()> {
    banner("6. Auction");
    let artifact = compile_contract("examples/ts/auction/Auction.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let auctioneer = LocalSigner::new(ALICE)?;
    let bidder = LocalSigner::new(BOB)?;
    fund(&mut provider, &auctioneer, 8)?;
    fund(&mut provider, &bidder, 9)?;

    // Constructor: (auctioneer, highestBidder, highestBid, deadline). The
    // deadline is a block height compared against the closing tx's nLockTime.
    let deadline: u32 = 800_000;
    let auctioneer_pk = pub_key(&auctioneer)?;
    let mut auction = RunarContract::new(artifact, vec![
        SdkValue::Bytes(auctioneer_pk.clone()),
        SdkValue::Bytes(auctioneer_pk),
        SdkValue::Int(0),
        SdkValue::Int(deadline as i64),
    ]);
    deploy(&mut auction, &mut provider, &auctioneer, 1_000)?;

    // bid() requires continuationAmount() >= current amount + bidAmount, so
    // the continuation output (`satoshis`) carries the old pot plus the bid.
    // There is no deadline check in bid(): nLockTime is a NOT-BEFORE, so a
    // script can require "not before T" but never "before T". Bidding stays
    // open until the auctioneer closes.
    let bid_opts = CallOptions { satoshis: Some(1_000 + 5_000), ..Default::default() };
    auction.call(
        "bid",
        &[SdkValue::Auto, SdkValue::Bytes(pub_key(&bidder)?), SdkValue::Int(5_000)],
        &mut provider, &bidder, Some(&bid_opts),
    )?;
    println!("highest bid: {:?}", auction.state().get("highestBid"));

    // close() requires nLockTime >= deadline (a block height, < 500000000)
    // and a non-final input sequence; setting `locktime` makes the SDK stamp
    // it and default every input's nSequence to 0xfffffffe. The tx is
    // mineable only once the chain reaches the deadline.
    let close_opts = CallOptions { locktime: Some(deadline), ..Default::default() };
    let (txid, _) = auction.call("close", &[SdkValue::Auto], &mut provider, &auctioneer, Some(&close_opts))?;
    println!("closed: {}", txid);
    Ok(())
}

// ============================================================================
// 7. OraclePriceFeed -- stateless, Rabin signature
//      settle(price: bigint, rabinSig: RabinSig, padding: ByteString, sig: Sig)
// ============================================================================

/// Rabin-sign `msg` with primes p, q (both 3 mod 4). On-chain verification is
///   (sig^2 + padding) mod n == SHA256(msg) mod n
/// with 0 <= padding < 65536 and sig < n; SHA256(msg) is read as an unsigned
/// little-endian integer. Returns (sig, padding).
fn rabin_sign(msg: &[u8], p: &BigUint, q: &BigUint) -> (BigUint, BigUint) {
    let n = p * q;
    let h = BigUint::from_bytes_le(&runar::prelude::sha256(msg)) % &n;
    let one = BigUint::from(1u32);
    let is_qr = |a: &BigUint, m: &BigUint| {
        let a = a % m;
        a == BigUint::from(0u32) || a.modpow(&((m - &one) >> 1), m) == one
    };
    for pad in 0u32..65_536 {
        let padding = BigUint::from(pad);
        let target = (&h + &n - (&padding % &n)) % &n;
        if !is_qr(&target, p) || !is_qr(&target, q) {
            continue;
        }
        let sp = target.modpow(&((p + &one) >> 2), p);
        let sq = target.modpow(&((q + &one) >> 2), q);
        // CRT: sig = sp (mod p), sig = sq (mod q).
        let q_inv = q.modpow(&(p - BigUint::from(2u32)), p);
        let p_inv = p.modpow(&(q - BigUint::from(2u32)), q);
        let sig = (&sp * q * &q_inv + &sq * p * &p_inv) % &n;
        return (sig, padding);
    }
    panic!("no Rabin padding below 65536");
}

fn example_oracle_price_feed() -> R<()> {
    banner("7. OraclePriceFeed");
    let artifact = compile_contract("examples/ts/oracle-price/OraclePriceFeed.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let receiver = LocalSigner::new(ALICE)?;
    fund(&mut provider, &receiver, 10)?;

    // The oracle's Rabin public key is the modulus n = p*q. These are the
    // repo's TEST primes; a real oracle uses its own large primes.
    let p: BigUint = "1361129467683753853853498429727072846227".parse().unwrap();
    let q: BigUint = "1361129467683753853853498429727082846007".parse().unwrap();
    let n = num_bigint::BigInt::from(&p * &q);

    // Constructor: (oraclePubKey: RabinPubKey, receiver: PubKey)
    let mut oracle = RunarContract::new(artifact, vec![SdkValue::BigInt(n), SdkValue::Bytes(pub_key(&receiver)?)]);
    deploy(&mut oracle, &mut provider, &receiver, 10_000)?;

    // The oracle signs num2bin(price, 8): the price as 8 little-endian bytes.
    let price: i64 = 65_000;
    let (sig, padding) = rabin_sign(&price.to_le_bytes(), &p, &q);
    // padding is a ByteString param: its unsigned little-endian bytes.
    let padding_hex = if padding == BigUint::from(0u32) { String::new() } else { to_hex(&padding.to_bytes_le()) };

    let (txid, _) = oracle.call(
        "settle",
        &[SdkValue::Int(price), SdkValue::BigInt(sig.into()), SdkValue::Bytes(padding_hex), SdkValue::Auto],
        &mut provider, &receiver, None,
    )?;
    println!("settled: {}", txid);
    Ok(())
}

// ============================================================================
// 8. CovenantVault -- stateless contract that calls checkPreimage itself
//      spend(sig: Sig, txPreimage: SigHashPreimage)
// ============================================================================

fn example_covenant_vault() -> R<()> {
    banner("8. CovenantVault");
    let artifact = compile_contract("examples/ts/covenant-vault/CovenantVault.runar.ts")?;
    let mut provider = MockProvider::new("testnet");
    let owner = LocalSigner::new(ALICE)?;
    let recipient = LocalSigner::new(BOB)?;
    fund(&mut provider, &owner, 11)?;

    // Constructor: (owner: PubKey, recipient: Addr, minAmount: bigint)
    let recipient_pkh = to_hex(&runar::prelude::hash160(&hex_bytes(&pub_key(&recipient)?)));
    let min_amount: i64 = 1_000;
    let mut vault = RunarContract::new(artifact, vec![
        SdkValue::Bytes(pub_key(&owner)?),
        SdkValue::Bytes(recipient_pkh.clone()),
        SdkValue::Int(min_amount),
    ]);
    deploy(&mut vault, &mut provider, &owner, 1_500)?;

    // spend() requires the tx's outputs to be EXACTLY one P2PKH output paying
    // minAmount to recipient (hash256 of that output == hashOutputs in the
    // preimage), so the call is terminal: `terminal_outputs` fixes the output
    // set and the fee comes out of the contract balance. Both args are Auto:
    // sign with `owner`, compute the preimage.
    let opts = CallOptions {
        terminal_outputs: Some(vec![TerminalOutput {
            script_hex: build_p2pkh_script(&recipient_pkh),
            satoshis: min_amount,
        }]),
        ..Default::default()
    };
    let (txid, _) = vault.call("spend", &[SdkValue::Auto, SdkValue::Auto], &mut provider, &owner, Some(&opts))?;
    println!("vault paid recipient: {}", txid);
    Ok(())
}

fn main() {
    let examples: [(&str, fn() -> R<()>); 8] = [
        ("P2PKH", example_p2pkh),
        ("Escrow", example_escrow),
        ("Counter", example_counter),
        ("FungibleToken", example_fungible_token),
        ("NFT", example_nft),
        ("Auction", example_auction),
        ("OraclePriceFeed", example_oracle_price_feed),
        ("CovenantVault", example_covenant_vault),
    ];
    for (name, run) in examples {
        if let Err(e) = run() {
            eprintln!("{} failed: {}", name, e);
            std::process::exit(1);
        }
    }
    println!("\nAll examples completed.");
}
