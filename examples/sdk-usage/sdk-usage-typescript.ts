/**
 * Rúnar SDK Usage Examples -- TypeScript
 *
 * Compiles, deploys and spends EIGHT REPRESENTATIVE Rúnar example contracts
 * with the runar-compiler and runar-sdk packages: P2PKH, Escrow, Counter,
 * FungibleToken, NFT, Auction, OraclePriceFeed and CovenantVault.
 *
 * R-243: this used to say "all 8 Rúnar example contracts". Eight is the right
 * count for this file, but the catalogue is roughly eighty contract
 * directories per tree across nine surfaces. See examples/README.md for the
 * measured count and the curated starting set.
 *
 * Every section runs against `MockProvider`, which validates each broadcast
 * by executing the real scripts (signatures, OP_PUSH_TX, covenants), so the
 * calls below have to be what the chain would accept. In production, swap it
 * for `WhatsOnChainProvider`, `GorillaPoolProvider`, `RPCProvider` or
 * `WalletProvider`.
 *
 * Each section follows the same pattern:
 *   1. Compile the contract source to a RunarArtifact.
 *   2. `new RunarContract(artifact, constructorArgs)` -- one arg per
 *      constructor parameter, in declaration order.
 *   3. `deploy(provider, signer, { satoshis })` -- funds a UTXO whose locking
 *      script is the compiled code with the constructor args spliced in at
 *      the artifact's `constructorSlots`, followed (stateful contracts only)
 *      by OP_RETURN and the serialized mutable state.
 *   4. `call(method, args, provider, signer, options)` -- builds, signs and
 *      broadcasts the spend. `args` holds the method's own parameters in
 *      declaration order:
 *        - `null` for a `Sig` param: the SDK signs with the passed signer;
 *        - `null` for a `SigHashPreimage` param of a stateless contract
 *          (CovenantVault): the SDK computes the BIP-143 preimage.
 *      Stateful contracts (StatefulSmartContract) never take the preimage,
 *      change or continuation params as args -- the SDK supplies them.
 *
 * Contract paths are relative to the repo root, so `main()` expects the repo
 * root as its working directory. In this monorepo the workspace packages are
 * not hoisted, so a bare `npx tsx` cannot resolve them;
 * tests/f0103-sdk-usage-references-compile.test.ts typechecks this file
 * (npx tsc --noEmit -p examples/sdk-usage/tsconfig.json) and runs `main()`
 * under vitest's package aliases:
 *   npx vitest run tests/f0103-sdk-usage-references-compile.test.ts
 */

import { readFileSync } from 'node:fs';
import { compile } from 'runar-compiler';
import {
  RunarContract,
  MockProvider,
  LocalSigner,
  buildP2PKHScript,
  pubkeyToPKH,
  serializeState,
  deserializeState,
} from 'runar-sdk';
import type { RunarArtifact } from 'runar-sdk';
import { generateRabinKeyPair, rabinSign } from 'runar-testing';

// =============================================================================
// Helpers
// =============================================================================

/** Compile a .runar.ts file (path relative to the repo root). */
function compileContract(filePath: string): RunarArtifact {
  const result = compile(readFileSync(filePath, 'utf-8'), { fileName: filePath });
  if (!result.artifact) {
    const errors = result.diagnostics
      .filter((d) => d.severity === 'error')
      .map((d) => `  ${d.message}`)
      .join('\n');
    throw new Error(`Compilation failed for ${filePath}:\n${errors}`);
  }
  const a = result.artifact;
  console.log(`Compiled ${a.contractName}: ${a.script.length / 2} bytes`);
  console.log(
    `  public methods: ${a.abi.methods
      .filter((m) => m.isPublic)
      .map((m) => `${m.name}(${m.params.map((p) => `${p.name}: ${p.type}`).join(', ')})`)
      .join(', ')}`,
  );
  return a;
}

// Deterministic test keys -- never use these for real funds.
const KEYS = {
  alice: '0000000000000000000000000000000000000000000000000000000000000a11',
  bob: '0000000000000000000000000000000000000000000000000000000000000b0b',
  carol: '0000000000000000000000000000000000000000000000000000000000000ca1',
};

let fundingCounter = 0;

/**
 * Give `signer` a spendable P2PKH UTXO in the mock provider. In production
 * the provider looks the wallet's UTXOs up on chain instead.
 */
async function fund(provider: MockProvider, signer: LocalSigner, satoshis = 1_000_000): Promise<void> {
  fundingCounter++;
  provider.addUtxo(await signer.getAddress(), {
    txid: fundingCounter.toString(16).padStart(64, '0'),
    outputIndex: 0,
    satoshis,
    script: buildP2PKHScript(await signer.getPublicKey()),
  });
}

function banner(title: string): void {
  console.log('\n' + '='.repeat(72) + `\n  ${title}\n` + '='.repeat(72));
}

// #############################################################################
//  1. P2PKH -- stateless, one method: unlock(sig: Sig, pubKey: PubKey)
// #############################################################################

async function exampleP2PKH(): Promise<void> {
  banner('1. P2PKH');
  const artifact = compileContract('examples/ts/p2pkh/P2PKH.runar.ts');

  const provider = new MockProvider('testnet');
  const alice = new LocalSigner(KEYS.alice);
  await fund(provider, alice);
  const alicePubKey = await alice.getPublicKey();

  // Constructor: (pubKeyHash: Addr) -- the real hash160 of the public key.
  const contract = new RunarContract(artifact, [pubkeyToPKH(alicePubKey)]);
  const { txid } = await contract.deploy(provider, alice, { satoshis: 10_000 });
  console.log('deployed:', txid);

  // unlock(sig, pubKey): null -> the SDK signs with `alice`. The unlocking
  // script pushes <sig> <pubKey> (declaration order); with a single public
  // method there is no method selector.
  const spend = await contract.call('unlock', [null, alicePubKey], provider, alice);
  console.log('spent:', spend.txid);
}

// #############################################################################
//  2. ESCROW -- stateless, two methods, two signatures each:
//       release(sellerSig: Sig, arbiterSig: Sig)
//       refund(buyerSig: Sig, arbiterSig: Sig)
// #############################################################################

async function exampleEscrow(): Promise<void> {
  banner('2. Escrow');
  const artifact = compileContract('examples/ts/escrow/Escrow.runar.ts');

  const provider = new MockProvider('testnet');
  const buyer = new LocalSigner(KEYS.alice);
  const seller = new LocalSigner(KEYS.bob);
  const arbiter = new LocalSigner(KEYS.carol);
  await fund(provider, buyer);
  await fund(provider, seller);

  // Constructor: (buyer: PubKey, seller: PubKey, arbiter: PubKey)
  const escrow = new RunarContract(artifact, [
    await buyer.getPublicKey(),
    await seller.getPublicKey(),
    await arbiter.getPublicKey(),
  ]);
  await escrow.deploy(provider, buyer, { satoshis: 20_000 });

  // `call()` signs every null Sig with ONE signer. release() needs the seller
  // AND the arbiter, so use the multi-signer flow: prepareCall builds the
  // transaction (funding inputs signed by the connected signer), each party
  // signs the contract input, and finalizeCall injects the signatures and
  // broadcasts. Escrow is stateless, so each party signs input 0 over the
  // full locking script. (The SDK may print a NULLFAIL hint about two
  // auto-signed Sig slots; it is aimed at `a || b` methods and does not
  // apply here -- release() needs both signatures.)
  escrow.connect(provider, seller);
  const lockingScript = escrow.getLockingScript();
  const prepared = await escrow.prepareCall('release', [null, null]);
  const txHex = prepared.tx.toHex();
  const [sellerIdx, arbiterIdx] = prepared.sigIndices as [number, number];
  const result = await escrow.finalizeCall(prepared, {
    [sellerIdx]: await seller.sign(txHex, 0, lockingScript, 20_000),
    [arbiterIdx]: await arbiter.sign(txHex, 0, lockingScript, 20_000),
  });
  // Unlocking script: <sellerSig> <arbiterSig> <0>. The trailing script
  // number selects the method by its index among the public methods
  // (release = 0, refund = 1); it is pushed because there are two of them.
  console.log('released to seller:', result.txid);
}

// #############################################################################
//  3. COUNTER -- stateful: increment(), decrement()
// #############################################################################

async function exampleCounter(): Promise<void> {
  banner('3. Counter (stateful)');
  const artifact = compileContract('examples/ts/stateful-counter/Counter.runar.ts');
  console.log('state fields:', artifact.stateFields);

  const provider = new MockProvider('testnet');
  const alice = new LocalSigner(KEYS.alice);
  await fund(provider, alice);

  // Constructor: (count: bigint). Locking script = code + OP_RETURN + state.
  const counter = new RunarContract(artifact, [0n]);
  await counter.deploy(provider, alice, { satoshis: 5_000 });

  // No user args. A StatefulSmartContract gets `checkPreimage` injected at
  // method entry and a state-continuation check at exit; the SDK supplies the
  // BIP-143 preimage (and the change outputs' params) itself and derives the
  // next state by interpreting the method, so `count` becomes 1 here. The
  // OP_PUSH_TX signature is derived on-chain from the preimage -- nothing
  // but the preimage is pushed for it.
  await counter.call('increment', [], provider, alice);
  console.log('after increment:', counter.state);
  await counter.call('decrement', [], provider, alice);
  console.log('after decrement:', counter.state);

  // State (de)serialization, as it appears after the OP_RETURN.
  // Every state field needs a value. `_spentOutpointHash` is the hidden last
  // field the compiler adds; `call()` sets it, so start from the current state.
  const stateHex = serializeState(artifact.stateFields ?? [], { ...counter.state, count: 7n });
  console.log('serialized {count: 7}:', stateHex, '->', deserializeState(artifact.stateFields ?? [], stateHex));
}

// #############################################################################
//  4. FUNGIBLE TOKEN -- stateful, multi-output
//       transfer(sig: Sig, to: PubKey, amount: bigint, outputSatoshis: bigint)
//       send(sig: Sig, to: PubKey, outputSatoshis: bigint)
//       merge(...)  -- two-input merge, see integration/ts/fungible-token.test.ts
// #############################################################################

async function exampleFungibleToken(): Promise<void> {
  banner('4. FungibleToken');
  const artifact = compileContract('examples/ts/token-ft/FungibleTokenExample.runar.ts');

  const provider = new MockProvider('testnet');
  const alice = new LocalSigner(KEYS.alice);
  const bob = new LocalSigner(KEYS.bob);
  await fund(provider, alice);
  const alicePubKey = await alice.getPublicKey();
  const bobPubKey = await bob.getPublicKey();

  // Constructor: (owner: PubKey, balance: bigint, mergeBalance: bigint,
  //               tokenId: ByteString)
  const tokenId = Buffer.from('RUNAR-FT-0001').toString('hex');
  const token = new RunarContract(artifact, [alicePubKey, 1_000n, 0n, tokenId]);
  await token.deploy(provider, alice, { satoshis: 1 });

  // transfer() calls addOutput twice: 300 to Bob, 700 back to Alice. Each
  // continuation output carries its own state; pass them in output order.
  const result = await token.call('transfer', [null, bobPubKey, 300n, 1n], provider, alice, {
    outputs: [
      { satoshis: 1, state: { owner: bobPubKey, balance: 300n, mergeBalance: 0n } },
      { satoshis: 1, state: { owner: alicePubKey, balance: 700n, mergeBalance: 0n } },
    ],
  });
  console.log('transfer txid:', result.txid);
  console.log('continuations:', result.continuations.map((c) => c.state));
}

// #############################################################################
//  5. NFT -- stateful
//       transfer(sig: Sig, newOwner: PubKey, outputSatoshis: bigint)
//       burn(sig: Sig)  -- no continuation: the token is destroyed
// #############################################################################

async function exampleNFT(): Promise<void> {
  banner('5. SimpleNFT');
  const artifact = compileContract('examples/ts/token-nft/NFTExample.runar.ts');

  const provider = new MockProvider('testnet');
  const alice = new LocalSigner(KEYS.alice);
  const bob = new LocalSigner(KEYS.bob);
  await fund(provider, alice);
  await fund(provider, bob);

  // Constructor: (owner: PubKey, tokenId: ByteString, metadata: ByteString)
  const nft = new RunarContract(artifact, [
    await alice.getPublicKey(),
    Buffer.from('RUNAR-NFT-0001').toString('hex'),
    Buffer.from('ipfs://QmExample').toString('hex'),
  ]);
  await nft.deploy(provider, alice, { satoshis: 1 });

  // Alice (current owner) signs; the new owner goes into the continuation.
  await nft.call('transfer', [null, await bob.getPublicKey(), 1n], provider, alice);
  console.log('owner after transfer:', nft.state.owner);

  // Bob, now the owner, burns it.
  const burn = await nft.call('burn', [null], provider, bob);
  console.log('burned:', burn.txid);
}

// #############################################################################
//  6. AUCTION -- stateful
//       bid(sig: Sig, bidder: PubKey, bidAmount: bigint)
//       close(sig: Sig)
// #############################################################################

async function exampleAuction(): Promise<void> {
  banner('6. Auction');
  const artifact = compileContract('examples/ts/auction/Auction.runar.ts');

  const provider = new MockProvider('testnet');
  const auctioneer = new LocalSigner(KEYS.alice);
  const bidder = new LocalSigner(KEYS.bob);
  await fund(provider, auctioneer);
  await fund(provider, bidder);

  // Constructor: (auctioneer, highestBidder, highestBid, deadline). The
  // deadline is a block height compared against the closing tx's nLockTime.
  const deadline = 800_000n;
  const auctioneerPubKey = await auctioneer.getPublicKey();
  const auction = new RunarContract(artifact, [auctioneerPubKey, auctioneerPubKey, 0n, deadline]);
  await auction.deploy(provider, auctioneer, { satoshis: 1_000 });

  // bid() checks the bidder's signature, bidAmount > highestBid, and that the
  // continuation output holds the pot plus the bid:
  //   continuationAmount() >= extractAmount(preimage) + bidAmount
  // so `satoshis` (the continuation value) is the old pot + the bid.
  //
  // There is no deadline check in bid(). nLockTime is a NOT-BEFORE: consensus
  // lets a spender stamp any locktime already in the past, so a script can
  // require "not before height T" but never "before height T". Bidding is
  // open until the auctioneer closes.
  await auction.call('bid', [null, await bidder.getPublicKey(), 5_000n], provider, bidder, {
    satoshis: 1_000 + 5_000,
  });
  console.log('after bid:', auction.state);

  // close() requires nLockTime >= deadline (and < 500000000, i.e. a block
  // height) and a non-final input sequence, without which consensus would
  // ignore nLockTime. Setting `locktime` makes the SDK stamp it and default
  // every input's nSequence to 0xfffffffe. The tx is mineable only once the
  // chain reaches `deadline`; MockProvider does not model chain height.
  const close = await auction.call('close', [null], provider, auctioneer, {
    locktime: Number(deadline),
  });
  console.log('closed:', close.txid);
}

// #############################################################################
//  7. ORACLE PRICE FEED -- stateless, Rabin signature
//       settle(price: bigint, rabinSig: RabinSig, padding: ByteString, sig: Sig)
// #############################################################################

async function exampleOraclePriceFeed(): Promise<void> {
  banner('7. OraclePriceFeed');
  const artifact = compileContract('examples/ts/oracle-price/OraclePriceFeed.runar.ts');

  const provider = new MockProvider('testnet');
  const receiver = new LocalSigner(KEYS.alice);
  await fund(provider, receiver);

  // The oracle's Rabin public key is the modulus n = p*q. runar-testing ships
  // a deterministic TEST key -- a real oracle uses its own large primes.
  const oracleKey = generateRabinKeyPair();

  // Constructor: (oraclePubKey: RabinPubKey, receiver: PubKey)
  const oracle = new RunarContract(artifact, [oracleKey.n, await receiver.getPublicKey()]);
  await oracle.deploy(provider, receiver, { satoshis: 10_000 });

  // The contract verifies the oracle signed num2bin(price, 8): the price as
  // 8 bytes, little-endian. Rabin verification on-chain checks
  //   (rabinSig^2 + padding) mod n == SHA256(msg) mod n
  // with 0 <= padding < 65536 and rabinSig < n.
  const price = 65_000n;
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setBigUint64(0, price, true);
  const { sig: rabinSig, padding } = rabinSign(msg, oracleKey);
  // padding is a ByteString param: pass its unsigned little-endian bytes.
  const paddingHex = padding === 0n ? '' : leHex(padding);

  const settle = await oracle.call('settle', [price, rabinSig, paddingHex, null], provider, receiver);
  console.log('settled at', price, ':', settle.txid);
}

function leHex(v: bigint): string {
  let hex = '';
  for (let x = v; x > 0n; x >>= 8n) hex += Number(x & 0xffn).toString(16).padStart(2, '0');
  return hex;
}

// #############################################################################
//  8. COVENANT VAULT -- stateless contract that calls checkPreimage itself
//       spend(sig: Sig, txPreimage: SigHashPreimage)
// #############################################################################

async function exampleCovenantVault(): Promise<void> {
  banner('8. CovenantVault');
  const artifact = compileContract('examples/ts/covenant-vault/CovenantVault.runar.ts');

  const provider = new MockProvider('testnet');
  const owner = new LocalSigner(KEYS.alice);
  const recipient = new LocalSigner(KEYS.bob);
  await fund(provider, owner);

  // Constructor: (owner: PubKey, recipient: Addr, minAmount: bigint)
  const recipientPKH = pubkeyToPKH(await recipient.getPublicKey());
  const minAmount = 1_000n;
  const vault = new RunarContract(artifact, [await owner.getPublicKey(), recipientPKH, minAmount]);
  await vault.deploy(provider, owner, { satoshis: 1_500 });

  // spend() requires the transaction's outputs to be EXACTLY one P2PKH output
  // paying `minAmount` to `recipient`:
  //   hash256(num2bin(minAmount, 8) || 0x19 76a914 <recipient> 88ac)
  //     == extractOutputHash(txPreimage)
  // so the call is terminal: `terminalOutputs` fixes the output set and the
  // fee comes out of the contract balance (1500 - 1000 here).
  // Both args are null: the SDK signs `sig` with `owner` and computes the
  // BIP-143 preimage for `txPreimage` (stateless contracts keep the
  // SigHashPreimage param in their ABI, so it is passed explicitly as null).
  const spend = await vault.call('spend', [null, null], provider, owner, {
    terminalOutputs: [{ scriptHex: buildP2PKHScript(recipientPKH), satoshis: Number(minAmount) }],
  });
  console.log('vault paid recipient:', spend.txid);
}

// #############################################################################
//  Main
// #############################################################################

export async function main(): Promise<void> {
  await exampleP2PKH();
  await exampleEscrow();
  await exampleCounter();
  await exampleFungibleToken();
  await exampleNFT();
  await exampleAuction();
  await exampleOraclePriceFeed();
  await exampleCovenantVault();
  console.log('\nAll examples completed.');
}

// Run when executed directly (not when imported by the test).
if (process.argv[1]?.endsWith('sdk-usage-typescript.ts')) {
  main().catch((error: unknown) => {
    console.error('\nExample failed:', error);
    process.exit(1);
  });
}
