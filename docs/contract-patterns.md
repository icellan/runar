# Contract Patterns

This guide walks through common smart contract patterns in Rúnar with complete code examples and explanations. Each pattern demonstrates a different capability of Bitcoin SV script, from simple spending conditions to stateful on-chain logic.

---

## Pay-to-Public-Key-Hash (P2PKH)

The simplest and most common Bitcoin contract. Funds can be spent by anyone who can produce a valid signature for the specified public key hash.

```typescript
import { SmartContract, assert, PubKey, Sig, Addr, hash160, checkSig } from 'runar-lang';

class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
```

**How it works:**

1. At deployment, `pubKeyHash` (a 20-byte address) is embedded in the locking script.
2. To spend, the unlocking script provides a signature and a public key.
3. The contract hashes the public key with `hash160` (SHA-256 then RIPEMD-160) and checks it matches the stored hash.
4. If the hash matches, it verifies the signature against the public key.

**Compiles to:** `OP_DUP OP_HASH160 <pubKeyHash> OP_EQUALVERIFY OP_CHECKSIG`

This is exactly the standard P2PKH script that most Bitcoin wallets use.

---

## Multi-Party Escrow

An escrow contract where funds can be released to the seller or refunded to the buyer, where each action also needs an arbiter's signature.

```typescript
import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';

class Escrow extends SmartContract {
  readonly buyer: PubKey;
  readonly seller: PubKey;
  readonly arbiter: PubKey;

  constructor(buyer: PubKey, seller: PubKey, arbiter: PubKey) {
    super(buyer, seller, arbiter);
    this.buyer = buyer;
    this.seller = seller;
    this.arbiter = arbiter;
  }

  public release(sellerSig: Sig, arbiterSig: Sig) {
    assert(checkSig(sellerSig, this.seller));
    assert(checkSig(arbiterSig, this.arbiter));
  }

  public refund(buyerSig: Sig, arbiterSig: Sig) {
    assert(checkSig(buyerSig, this.buyer));
    assert(checkSig(arbiterSig, this.arbiter));
  }
}
```

**How it works:**

- **`release`**: needs the seller's and the arbiter's signatures.
- **`refund`**: needs the buyer's and the arbiter's signatures.
- The contract does not enforce who is paid. The two signers build and verify the payout transaction.
- The three keys must be distinct and independently controlled; the contract does not check it. There is no timeout: if the arbiter's key is lost, or the other parties refuse to sign, the funds stay locked.
- Each signature is its own parameter. A `Sig` value can be consumed only once, so `checkSig(sig, a) || checkSig(sig, b)` does not compile.

Because this contract has two public methods, the compiler generates a dispatch table. The unlocking script includes a method index (`0n` for `release`, `1n` for `refund`) in addition to the signatures.

---

## Stateful Counter (OP_PUSH_TX)

A contract whose state persists across transactions. The counter can be incremented or decremented, and the updated value is carried to the next UTXO.

```typescript
import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint = 0n; // mutable with default — excluded from constructor

  constructor() {
    super();
  }

  public increment() {
    this.count++;
  }

  public decrement() {
    assert(this.count > 0n);
    this.count--;
  }
}
```

**How it works:**

1. The `count` property is mutable (no `readonly`), making this a stateful contract. The `= 0n` initializer gives it a default value, so it doesn't need to be passed as a constructor argument.
2. Extending `StatefulSmartContract` tells the compiler to automatically handle the OP_PUSH_TX pattern. For every public method, the compiler injects a preimage check at entry.
3. `this.count++` / `this.count--` updates the in-memory state.
4. Because these methods mutate state, the compiler automatically appends a state continuation assertion at the end — it serializes the updated state, hashes it, and verifies the transaction output carries the new state forward.

> **Property Initializers:** Properties with `= value` defaults are excluded from the constructor. Only properties without initializers need to be passed as constructor arguments. This significantly simplifies constructors for contracts with many default values. Initializers must be literal values (`0n`, `true`, `false`, or hex byte strings).

**State lifecycle:**

```
Deploy:    UTXO with count=0
Increment: Spend UTXO, create new UTXO with count=1
Increment: Spend UTXO, create new UTXO with count=2
Decrement: Spend UTXO, create new UTXO with count=1
```

---

## Fungible Token (FT)

A simple fungible token where ownership can be transferred. The owner and balance are mutable state.

> **Supply is not fixed by this pattern.** The constructor is permissionless and nothing binds a UTXO to a genesis transaction, so anyone can deploy a copy with the same `tokenId` and any balance. A real token needs a genesis binding that this sketch does not have.

```typescript
import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

class FungibleToken extends StatefulSmartContract {
  owner: PubKey;           // stateful: current token owner
  balance: bigint;         // stateful: token balance in this UTXO
  /** @embedAlways */
  readonly tokenId: ByteString; // immutable: token identifier

  constructor(owner: PubKey, balance: bigint, tokenId: ByteString) {
    super(owner, balance, tokenId);
    this.owner = owner;
    this.balance = balance;
    this.tokenId = tokenId;
  }

  // Split: 1 input → 2 outputs (recipient + change)
  public transfer(sig: Sig, to: PubKey, amount: bigint, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    assert(amount > 0n);
    assert(amount <= this.balance);

    // addOutput(satoshis, owner, balance) — args match mutable props in order
    this.addOutput(outputSatoshis, to, amount);
    this.addOutput(outputSatoshis, this.owner, this.balance - amount);
  }

  // Simple send: 1 input → 1 output, full balance
  public send(sig: Sig, to: PubKey, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    this.addOutput(outputSatoshis, to, this.balance);
  }

}
```

**How it works:**

1. Each UTXO tracks an `owner` and a `balance` — the number of tokens it holds.
2. **Split (transfer)**: The owner signs and specifies a recipient and amount. `addOutput` registers two outputs: one for the recipient with the transferred amount, and one for the sender with the remaining balance. The compiler verifies both outputs against the transaction's `hashOutputs`.
3. **Send**: Transfers the full balance to a new owner in a single output.
4. **Merge** is left out on purpose. A merge must authenticate the other input's balance against its parent transaction; a balance passed as a plain argument can be any number. The [`token-ft` example](../examples/ts/token-ft/FungibleTokenExample.runar.ts) does this through `otherParentTx` (companion-parent merge, W8). Pin: `packages/runar-testing/src/__tests__/w8-token-ft-solo-merge-known-broken.test.ts`.

No method reads `tokenId`, so without `@embedAlways` the compiler would drop it from the locking script. With the directive it is baked in at deploy time and every continuation keeps it.

---

## Non-Fungible Token (NFT)

An NFT with a unique token ID, metadata, and a burn function.

```typescript
import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

class SimpleNFT extends StatefulSmartContract {
  owner: PubKey;                   // stateful
  /** @embedAlways */
  readonly tokenId: ByteString;    // immutable: unique identifier
  /** @embedAlways */
  readonly metadata: ByteString;   // immutable: metadata URI/hash

  constructor(owner: PubKey, tokenId: ByteString, metadata: ByteString) {
    super(owner, tokenId, metadata);
    this.owner = owner;
    this.tokenId = tokenId;
    this.metadata = metadata;
  }

  public transfer(sig: Sig, newOwner: PubKey, outputSatoshis: bigint) {
    assert(checkSig(sig, this.owner));
    // addOutput(satoshis, owner) — single mutable prop
    this.addOutput(outputSatoshis, newOwner);
  }

  public burn(sig: Sig) {
    assert(checkSig(sig, this.owner));
    // No addOutput and no state mutation = token destroyed
  }
}
```

No method reads `tokenId` or `metadata`, so `@embedAlways` is what keeps them in the locking script. It does not make them unique: anyone can deploy another UTXO with the same values.

**Key difference from FT:** The NFT has a single mutable property (`owner`), so `addOutput` takes just satoshis and the new owner. The `burn` method uses neither `addOutput` nor direct state mutation, so the compiler only injects the preimage check — no state continuation. The token ceases to exist.

---

## Oracle Integration (Rabin Signatures)

A contract that uses an external data feed (oracle) verified via Rabin signatures. This example only pays out if the oracle-attested price exceeds a threshold.

```typescript
import {
  SmartContract, assert, PubKey, Sig, ByteString,
  RabinSig, RabinPubKey, checkSig, verifyRabinSig, num2bin
} from 'runar-lang';

class OraclePriceFeed extends SmartContract {
  readonly oraclePubKey: RabinPubKey;
  readonly receiver: PubKey;

  constructor(oraclePubKey: RabinPubKey, receiver: PubKey) {
    super(oraclePubKey, receiver);
    this.oraclePubKey = oraclePubKey;
    this.receiver = receiver;
  }

  public settle(price: bigint, rabinSig: RabinSig, padding: ByteString, sig: Sig) {
    // Verify the oracle signed this price
    const msg = num2bin(price, 8n);
    assert(verifyRabinSig(msg, rabinSig, padding, this.oraclePubKey));

    // Price must exceed threshold
    assert(price > 50000n);

    // Receiver must sign
    assert(checkSig(sig, this.receiver));
  }
}
```

**How it works:**

1. The oracle publishes a price along with a Rabin signature.
2. `num2bin(price, 8n)` encodes the price as an 8-byte little-endian byte string (the message that was signed).
3. `verifyRabinSig` checks the Rabin signature against the oracle's public key. This proves the oracle attested to this specific price.
4. The contract enforces a business rule: `price > 50000n`.
5. The receiver must also sign the transaction.

Rabin signatures are used instead of ECDSA for oracle data because they are simpler to verify in Script and can sign arbitrary messages without the complexities of sighash construction.

---

## Covenant Enforcement

Covenants restrict how a UTXO can be spent by inspecting the spending transaction itself. This vault contract requires the owner's signature and allows one outcome only: a single P2PKH output paying `minAmount` satoshis to the pre-specified recipient.

```typescript
import {
  SmartContract, assert, checkSig, checkPreimage, cat, num2bin, hash256, extractOutputHash
} from 'runar-lang';
import type { Addr, PubKey, Sig, SigHashPreimage } from 'runar-lang';

class CovenantVault extends SmartContract {
  readonly owner: PubKey;
  readonly recipient: Addr;
  readonly minAmount: bigint;

  constructor(owner: PubKey, recipient: Addr, minAmount: bigint) {
    super(owner, recipient, minAmount);
    this.owner = owner;
    this.recipient = recipient;
    this.minAmount = minAmount;
  }

  public spend(sig: Sig, txPreimage: SigHashPreimage) {
    assert(checkSig(sig, this.owner));
    assert(checkPreimage(txPreimage));

    const p2pkhScript = cat(cat('1976a914', this.recipient), '88ac');
    const expectedOutput = cat(num2bin(this.minAmount, 8n), p2pkhScript);
    assert(hash256(expectedOutput) === extractOutputHash(txPreimage));
  }
}
```

**How it works:**

The contract builds the expected output (8-byte amount followed by the P2PKH script for `recipient`) and compares its hash with `hashOutputs` from the preimage. `hashOutputs` commits to every output, so the spending transaction can have exactly this one output, with exactly `minAmount` satoshis. The owner's signature proves authorization; the covenant rule constrains what the owner can do with it.

> **Pin the sighash type in stateless covenants.** The compiler auto-injects a
> `assert(extractSigHashType(txPreimage) === 0x41)` (SIGHASH_ALL | FORKID) pin for
> `StatefulSmartContract`, but a stateless `SmartContract` that calls
> `checkPreimage` manually gets no such pin. A permissive flag
> (ANYONECANPAY / SINGLE / NONE) zeroes preimage fields such as
> `hashPrevouts`, `hashOutputs`, and `sequence`, which can defeat a covenant that
> reads them (e.g. via `extractHashOutputs` / `extractHashPrevouts` /
> `extractSequence`). If your covenant relies on any of those fields, assert the
> sighash type yourself: `assert(extractSigHashType(txPreimage) === 0x41n);`.

---

## On-Chain Auction

A stateful auction where bidders can submit increasing bids, and the auctioneer closes it at or after a set block height (`deadline`).

```typescript
import {
  StatefulSmartContract, assert, PubKey, Sig,
  checkSig, extractLocktime, extractSequence, extractAmount, continuationAmount
} from 'runar-lang';

class Auction extends StatefulSmartContract {
  readonly auctioneer: PubKey;
  highestBidder: PubKey;       // stateful
  highestBid: bigint = 0n;     // stateful with default — excluded from constructor
  readonly deadline: bigint;   // block height deadline

  constructor(auctioneer: PubKey, highestBidder: PubKey, deadline: bigint) {
    super(auctioneer, highestBidder, deadline);
    this.auctioneer = auctioneer;
    this.highestBidder = highestBidder;
    this.deadline = deadline;
  }

  // StatefulSmartContract automatically injects:
  // - checkPreimage at method entry
  // - state continuation (hash256 of the continuation output, built from
  //   getStateScript() plus the code part, === extractOutputHash)
  //   at method exit for any method that mutates state
  // The developer only writes the business logic.

  public bid(bidder: PubKey, bidAmount: bigint) {
    assert(bidAmount > this.highestBid);
    // The bid must be paid into the pot: the continuation carries the prior
    // pot plus the new bid (see "Value of the state continuation" in the
    // language reference). The compiler's own `>= input` floor alone would
    // let a bid pay nothing.
    assert(continuationAmount() >= extractAmount(this.txPreimage) + bidAmount);
    // No deadline check — see "Why bid has no deadline" below.
    this.highestBidder = bidder;
    this.highestBid = bidAmount;
    // State continuation is auto-injected because state was mutated
  }

  public close(sig: Sig) {
    assert(checkSig(sig, this.auctioneer));
    assert(extractLocktime(this.txPreimage) >= this.deadline);
    assert(extractLocktime(this.txPreimage) < 500000000n);
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);
    // No state continuation injected -- no state mutation
  }
}
```

**How it works:**

- **`bid`**: Anyone can bid, for as long as the auction UTXO is unspent. The bid must exceed the current highest bid, and the bidder must pay it: the new UTXO holds at least the old one's value plus `bidAmount` (`>=`, so a bidder may add more). State is updated with the new highest bidder and bid amount. This simplified auction never refunds an outbid bidder, so the pot is at least the deposit plus every bid, not exactly that.
- **`close`**: Only the auctioneer can close, and only once the chain has reached the deadline. No state is propagated -- the auction UTXO is consumed. `close` checks only the auctioneer's signature and the time conditions; it commits to no payout output, so where the funds go is decided by the auctioneer-signed spending transaction.

This pattern demonstrates combining multiple stateful fields, a one-directional
time condition via locktime, and two distinct spending paths with different
authorization rules.

### Why `bid` has no deadline

`nLockTime` is chosen by the **spender** and enforced by consensus as a
NOT-BEFORE: the transaction becomes mineable once the chain has reached it.
Nothing about it bounds the chain from above.

So `assert(extractLocktime(p) >= T)` is sound — the spend cannot confirm before
T — while `assert(extractLocktime(p) < T)` proves nothing whatsoever. A bidder
at height T + 1000 writes `nLockTime = T - 1`, the node mines it (T - 1 is long
past), and the script happily sees `T - 1 < T`. The check reads like a deadline
and enforces nothing. `currentBlockHeight()` is sugar for the same field and
carries the same caveat despite its name; read it as `txLocktime()` (it does
pin itself to the block-height domain: every call asserts the value is below
500000000).

A contract that genuinely needs "before T" needs a time source it can read as
**state** — an oracle, or a tick transaction the contract can verify — not the
spending transaction's own locktime. v1 ships no such source, so the canonical
auction drops the exclusive bidding window and documents that late bids land
until the auctioneer closes.

> **Pin the locktime domain.** Consensus reads an `nLockTime` below 500000000
> as a block height and one at or above it as a Unix timestamp. A timestamp is
> far past any height, so without the `< 500000000n` assert above the
> auctioneer could close at once by stamping `nLockTime = 500000000`. The
> compiler refuses a lower-bound locktime compare on any path that does not
> assert the domain (`>= 500000000n` instead for a deadline in Unix time).

> **Pair `extractLocktime` with an `extractSequence` finality guard.** A
> transaction's `nLockTime` is only enforced by consensus when at least one
> input is *non-final* — i.e. its `nSequence` is below `0xffffffff`. If every
> input is final, miners ignore `nLockTime` entirely, so a
> `extractLocktime(preimage) >= deadline` assertion can be bypassed by a
> hand-built all-final-sequence spend — which is exactly why `close` above
> carries both asserts, not just the locktime one. To make a locktime gate
> consensus-enforced, also assert the spend is non-final:
> `assert(extractSequence(this.txPreimage) !== 0xffffffffn);`. The compiler emits
> an advisory warning for any method that reads `extractLocktime` without such a
> guard. `extractSequence` returns the UNSIGNED 32-bit wire field, so the
> comparison means what it reads as. (Before the W1 fix the four 32-bit
> extractors ended in a bare `OP_BIN2NUM` and decoded sign-magnitude, which made
> the sentinel read as a negative script number — a `< 0xffffffffn` guard was
> then true for exactly the value it excluded. A `<=` bound on the sentinel is
> still a tautology and is not accepted as a guard.) The SDK's `CallOptions`
> help on the tx side: when you set a non-zero
> `locktime`, `sequence` defaults to `0xfffffffe` (non-final) automatically — but
> the covenant itself must still assert the sequence bound so no other unlocking
> path can supply an all-final tx.

---

## Schnorr Zero-Knowledge Proof

A stateless contract that verifies a Schnorr ZKP proof on-chain, demonstrating the EC (elliptic curve) builtins. The prover proves knowledge of a private key `k` such that `P = k*G` without revealing `k`. This is the contract shipped as `examples/ts/schnorr-zkp/SchnorrZKP.runar.ts` (with its comments trimmed); `tests/gk-bug-011-contract-patterns-schnorr.test.ts` compiles both and requires the same script.

```typescript
import {
  SmartContract, assert, within,
  ecAdd, ecMul, ecMulGen, ecPointX, ecPointY, ecOnCurve,
  hash256, cat, bin2num,
} from 'runar-lang';
import type { Point } from 'runar-lang';

class SchnorrZKP extends SmartContract {
  readonly pubKey: Point;

  constructor(pubKey: Point) {
    super(pubKey);
    this.pubKey = pubKey;
  }

  public verify(rPoint: Point, s: bigint) {
    // s must be in [1, n), n = the secp256k1 group order (malleability gate)
    assert(within(
      s,
      1n,
      115792089237316195423570985008687907852837564279074904382605163141518161494337n,
    ));

    // Both points must be on the curve. The identity O (the all-zero blob)
    // is not, and with pubKey = O the check below would collapse to s*G == R.
    assert(ecOnCurve(rPoint));
    assert(ecOnCurve(this.pubKey));

    // Fiat-Shamir: the challenge is derived on-chain, never chosen by the spender
    const e = bin2num(hash256(cat(rPoint, this.pubKey)));

    // Left side: s*G
    const sG = ecMulGen(s);

    // Right side: R + e*P
    const eP = ecMul(this.pubKey, e);
    const rhs = ecAdd(rPoint, eP);

    // Verify equality
    assert(ecPointX(sG) === ecPointX(rhs));
    assert(ecPointY(sG) === ecPointY(rhs));
  }
}
```

**How it works:**

The Schnorr identification protocol, made non-interactive with the Fiat-Shamir heuristic:

1. **Prover** picks a random nonce `r` and computes the commitment `R = r*G`.
2. **Challenge** `e = bin2num(hash256(R || P))` is a hash of the commitment and the public key, so the prover cannot pick a convenient `e`.
3. **Prover** computes `s = r + e*k (mod n)`.
4. **Verifier** (the locking script) recomputes `e` and checks that `s*G === R + e*P`.

In the Bitcoin contract context, the spender provides only `(R, s)` in the unlocking script (scriptSig). The locking script contains the public key `P`, derives `e` itself, and verifies the proof equation using on-chain EC arithmetic.

> **Never take `e` from the unlocking script.** A verifier that accepts a spender-chosen `e` is forgeable for any public key: pick any `s` and `e`, set `R = s*G - e*P`, and the equation holds with no knowledge of `k`. The `within` bound on `s` closes a separate malleability: EC scalars are not reduced mod `n`, so `s` and `s + n` would otherwise both verify.

> **Still a proof of knowledge, not a spend authorization.** `e` binds `R` and `P` but not the spending transaction, so a published `(R, s)` replays against any UTXO locked to the same `pubKey`, and reusing a nonce `r` across two proofs reveals `k`. See the warnings in the shipped contract's header.

**Key EC builtins used:**

- `within(s, 1n, n)` -- bounds the response to the canonical scalar range
- `ecOnCurve(rPoint)` / `ecOnCurve(this.pubKey)` -- validate that both points are on the secp256k1 curve (which rejects the identity)
- `hash256(cat(rPoint, this.pubKey))` + `bin2num` -- the Fiat-Shamir challenge `e`
- `ecMulGen(s)` -- computes `s*G` using the hardcoded generator point
- `ecMul(this.pubKey, e)` -- computes `e*P` (scalar multiplication of the public key)
- `ecAdd(rPoint, eP)` -- computes `R + e*P` (point addition)
- `ecPointX` / `ecPointY` -- extracts coordinates for comparison

> **Note:** Each `ecMul`/`ecMulGen` call generates roughly 424 KB of Bitcoin Script due to the 257-iteration double-and-add loop. The compiled locking script is 874,980 bytes. That is within consensus limits but over the 500,000-byte default script-size policy of a BSV node, so a stock-policy node will not relay a spend of it; see [Script size and relay policy](language-reference.md#script-size-and-relay-policy).

---

## Pattern Summary

| Pattern | Stateful | Key Techniques |
|---------|----------|----------------|
| P2PKH | No | `hash160`, `checkSig` |
| Escrow | No | Multiple public methods, `\|\|` for multi-party auth |
| Counter | Yes | OP_PUSH_TX, automatic state continuation via `StatefulSmartContract` |
| Fungible Token | Yes | Owner transfer via state update |
| NFT | Yes | Transfer + burn (no state continuation) |
| Oracle | No | Rabin signatures, `verifyRabinSig`, `num2bin` |
| Covenant | No | `checkPreimage` for transaction introspection |
| Auction | Yes | Multiple stateful fields, a NOT-BEFORE locktime gate + finality guard, two spending paths |
| PostQuantumWallet | No | `verifyWOTS` — WOTS+ one-time PQ signature (~20 KB script) |
| SPHINCSWallet | No | `verifySLHDSA_SHA2_128s` — SLH-DSA stateless PQ signature (~203 KB script) |
| SchnorrZKP | No | `ecMulGen`, `ecMul`, `ecAdd`, `ecOnCurve` — on-chain Schnorr ZKP via EC arithmetic |
