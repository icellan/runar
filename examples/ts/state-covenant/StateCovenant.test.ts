// INTERPRETER-ONLY: spendability covered by integration/zig/src/state_covenant_test.zig
// (real deploy + spend on a live regtest node: two accepts plus four reject cases;
//  it compiles THIS directory's StateCovenant.runar.ts and checks the bytes against
//  conformance/tests/state-covenant/expected-script.hex). No real-crypto witness exists
//  because the contract is Go-only codegen (compilers: ["go"]) — see
//  conformance/witnesses/coverage-ledger.json entry "state-covenant".
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract, ALICE, BOB, signTestMessage } from 'runar-testing';
import { createHash } from 'node:crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'StateCovenant.runar.ts'), 'utf8');

const OWNER = ALICE.pubKey;
const SIG = signTestMessage(ALICE.privKey);
const BOB_SIG = signTestMessage(BOB.privKey);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const BB_P = 2013265921n;

function bbFieldMul(a: bigint, b: bigint): bigint {
  return (a * b) % BB_P;
}

function sha256(hex: string): string {
  return createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
}

function hash256(hex: string): string {
  return sha256(sha256(hex));
}

function buildMerkleTree(leaves: string[]): {
  root: string;
  getProof: (index: number) => { proof: string; leaf: string };
} {
  let level = [...leaves];
  const layers: string[][] = [level];

  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(sha256(level[i]! + level[i + 1]!));
    }
    level = next;
    layers.push(level);
  }

  return {
    root: level[0]!,
    getProof(index: number) {
      const siblings: string[] = [];
      let idx = index;
      for (let d = 0; d < layers.length - 1; d++) {
        siblings.push(layers[d]![idx ^ 1]!);
        idx = idx >> 1;
      }
      return { proof: siblings.join(''), leaf: leaves[index]! };
    },
  };
}

function stateRootForBlock(n: number): string {
  return sha256(Buffer.from([n]).toString('hex'));
}

// Build a fixed 16-leaf SHA-256 Merkle tree used across all tests.
// The tree root becomes the verifyingKeyHash constructor argument.
const MERKLE_LEAVES: string[] = [];
for (let i = 0; i < 16; i++) {
  MERKLE_LEAVES.push(sha256(Buffer.from([i]).toString('hex')));
}
const MERKLE_TREE = buildMerkleTree(MERKLE_LEAVES);
const VERIFYING_KEY_HASH = MERKLE_TREE.root;
const LEAF_INDEX = 3;

const GENESIS_STATE_ROOT = '00'.repeat(32);

function buildAdvanceArgs(preStateRoot: string, newBlockNumber: bigint) {
  const newStateRoot = stateRootForBlock(Number(newBlockNumber));
  const batchDataHash = hash256(preStateRoot + newStateRoot);
  const proofFieldA = 1000000n;
  const proofFieldB = 2000000n;
  const proofFieldC = bbFieldMul(proofFieldA, proofFieldB);
  const { proof, leaf } = MERKLE_TREE.getProof(LEAF_INDEX);

  return {
    sig: SIG,
    newStateRoot,
    newBlockNumber,
    batchDataHash,
    preStateRoot,
    proofFieldA,
    proofFieldB,
    proofFieldC,
    merkleLeaf: leaf,
    merkleProof: proof,
    merkleIndex: BigInt(LEAF_INDEX),
  };
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('StateCovenant', () => {
  it('starts with initial state', () => {
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    expect(c.state.stateRoot).toBe(GENESIS_STATE_ROOT);
    expect(c.state.blockNumber).toBe(0n);
  });

  it('advances state with valid proof', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 1n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', args);
    expect(r.success).toBe(true);
    expect(c.state.stateRoot).toBe(args.newStateRoot);
    expect(c.state.blockNumber).toBe(1n);
  });

  it('chains multiple advances (0 -> 1 -> 2 -> 3)', () => {
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });

    let pre = GENESIS_STATE_ROOT;
    for (let block = 1; block <= 3; block++) {
      const args = buildAdvanceArgs(pre, BigInt(block));
      const r = c.call('advanceState', args);
      expect(r.success).toBe(true);
      expect(c.state.blockNumber).toBe(BigInt(block));
      pre = args.newStateRoot;
    }
  });

  it('rejects a signature by another key, with a valid proof (F-0200)', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 1n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', { ...args, sig: BOB_SIG });
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/^checkSig: the signature is non-empty and does not verify/);
    expect(c.state.stateRoot).toBe(GENESIS_STATE_ROOT);
    expect(c.state.blockNumber).toBe(0n);
  });

  it('rejects wrong pre-state root', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 1n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', { ...args, preStateRoot: 'ff'.repeat(32) });
    expect(r.success).toBe(false);
  });

  it('rejects a mismatched pre-state root even when the transition digest is consistent with it (F-1144)', () => {
    // The older wrong-pre-state case swaps the root but keeps the digest built
    // for the ORIGINAL root, so the hash256 binding fails as well and the
    // rejection cannot be attributed to the state-root equality check. Here the
    // digest is recomputed for the supplied (well-typed, 32-byte) root, so the
    // call is fully consistent except that the covenant does not hold that root.
    const mismatched = 'ff'.repeat(32);
    const args = buildAdvanceArgs(mismatched, 1n);
    expect(args.batchDataHash).toBe(hash256(mismatched + args.newStateRoot));

    // Accepted control: the SAME arguments against a covenant whose stored
    // root is the supplied one. Everything else (proof, Merkle path, block
    // number, digest) is identical, so the stored root is the sole difference.
    const control = TestContract.fromSource(source, {
      stateRoot: mismatched,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    expect(control.call('advanceState', args).success).toBe(true);

    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', args);
    expect(r.success).toBe(false);
    // State must be untouched by the refused call.
    expect(c.state.stateRoot).toBe(GENESIS_STATE_ROOT);
    expect(c.state.blockNumber).toBe(0n);
  });

  it('rejects non-increasing block number', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 3n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 5n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', { ...args, newBlockNumber: 3n });
    expect(r.success).toBe(false);
  });

  it('rejects invalid Baby Bear proof', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 1n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', { ...args, proofFieldC: 99999n });
    expect(r.success).toBe(false);
  });

  it('rejects invalid Merkle proof (wrong leaf)', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 1n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', { ...args, merkleLeaf: 'aa'.repeat(32) });
    expect(r.success).toBe(false);
  });

  it('rejects wrong batch data hash', () => {
    const args = buildAdvanceArgs(GENESIS_STATE_ROOT, 1n);
    const c = TestContract.fromSource(source, {
      stateRoot: GENESIS_STATE_ROOT,
      blockNumber: 0n,
      verifyingKeyHash: VERIFYING_KEY_HASH,
      owner: OWNER,
    });
    const r = c.call('advanceState', { ...args, batchDataHash: 'bb'.repeat(32) });
    expect(r.success).toBe(false);
  });
});
