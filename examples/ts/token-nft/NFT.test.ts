// INTERPRETER-ONLY: spendability covered by conformance/witnesses/real-crypto/token-nft.json
// (real deploy->call->@bsv/sdk Spend on THIS source, with a pinned expectedState).
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'NFTExample.runar.ts'), 'utf8');

const ALICE_PK = ALICE.pubKey;
const BOB_PK = BOB.pubKey;
const ALICE_SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);
const TOKEN_ID = 'deadbeef01020304';
const METADATA = 'cafebabe';
const SATS = 1000n;

describe('SimpleNFT', () => {
  function makeNFT(owner = ALICE_PK) {
    return TestContract.fromSource(source, {
      owner,
      tokenId: TOKEN_ID,
      metadata: METADATA,
    });
  }

  it('transfers ownership', () => {
    const nft = makeNFT();
    const result = nft.call('transfer', {
      sig: ALICE_SIG,
      newOwner: BOB_PK,
      outputSatoshis: SATS,
    });
    expect(result.success).toBe(true);
    expect(result.outputs).toHaveLength(1);
    expect(result.outputs[0]!.owner).toBe(BOB_PK);
  });

  it('burns the token with no outputs', () => {
    const nft = makeNFT();
    const result = nft.call('burn', { sig: ALICE_SIG });
    expect(result.success).toBe(true);
    expect(result.outputs).toHaveLength(0);
  });

  it('preserves immutable properties after transfer', () => {
    const nft = makeNFT();
    nft.call('transfer', { sig: ALICE_SIG, newOwner: BOB_PK, outputSatoshis: SATS });
    // tokenId and metadata are readonly — they don't change
    expect(nft.state.tokenId).toBe(TOKEN_ID);
    expect(nft.state.metadata).toBe(METADATA);
  });

  it('a successful transfer yields a continuation that keeps the token identity and authorizes the new owner (F-1160)', () => {
    // The older immutability case discards the transfer result and reads fields
    // off the ORIGINAL instance, which says nothing about the successor. Here
    // the successor is rebuilt from what the transfer actually produced: its
    // owner comes from the continuation output, and tokenId / metadata are the
    // readonly fields the original carries (the output snapshot holds only the
    // mutable owner; the readonly fields live in the code part). It must then
    // authorize the NEW owner's next call and refuse the old owner's.
    const nft = makeNFT();
    const first = nft.call('transfer', { sig: ALICE_SIG, newOwner: BOB_PK, outputSatoshis: SATS });
    expect(first.success, first.error).toBe(true);
    expect(first.outputs).toHaveLength(1);
    expect(first.outputs[0]!.owner).toBe(BOB_PK);
    expect(first.outputs[0]!.satoshis).toBe(SATS);

    const successorState = () => ({
      owner: first.outputs[0]!.owner as string,
      tokenId: nft.state.tokenId as string,
      metadata: nft.state.metadata as string,
    });
    const successor = TestContract.fromSource(source, successorState());
    expect(successor.state.tokenId).toBe(TOKEN_ID);
    expect(successor.state.metadata).toBe(METADATA);

    // The previous owner can no longer spend the continuation ...
    const stale = TestContract.fromSource(source, successorState());
    expect(stale.call('transfer', { sig: ALICE_SIG, newOwner: ALICE_PK, outputSatoshis: SATS }).success).toBe(false);
    // ... and the new owner can, handing it on.
    const second = successor.call('transfer', { sig: BOB_SIG, newOwner: ALICE_PK, outputSatoshis: SATS });
    expect(second.success, second.error).toBe(true);
    expect(second.outputs).toHaveLength(1);
    expect(second.outputs[0]!.owner).toBe(ALICE_PK);
    // Identity is unchanged after the second hop as well.
    expect(successor.state.tokenId).toBe(TOKEN_ID);
    expect(successor.state.metadata).toBe(METADATA);
  });
});
