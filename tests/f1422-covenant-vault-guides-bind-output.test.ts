/**
 * F-1422: the CovenantVault taught by each format guide pays one fixed output,
 * and the prose says so.
 *
 * Proves: the snippet in the go, move, solidity and typescript guides accepts
 * the one P2PKH output of exactly the configured amount to the configured
 * recipient, and rejects another recipient, a larger and a smaller amount, and
 * an added output. No guide calls that amount a minimum.
 * Does not prove: anything about the compiled script. The snippets run in the
 * interpreter with a supplied hashOutputs, not in a transaction.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { TestContract, ALICE, signTestMessage } from '../packages/runar-testing/src/index.js';

const GUIDES = [
  { doc: 'docs/formats/go.md', fence: 'go', ext: 'go' },
  { doc: 'docs/formats/move.md', fence: 'move', ext: 'move' },
  { doc: 'docs/formats/solidity.md', fence: 'solidity', ext: 'sol' },
  { doc: 'docs/formats/typescript.md', fence: 'typescript', ext: 'ts' },
];
const RECIPIENT = '11'.repeat(20);
const OTHER = '22'.repeat(20);
const AMOUNT = 5000n;

const read = (doc: string) => readFileSync(resolve(__dirname, '..', doc), 'utf8');
const hash256 = (hex: string) => {
  const sha = (b: Buffer) => createHash('sha256').update(b).digest();
  return new Uint8Array(sha(sha(Buffer.from(hex, 'hex'))));
};
const p2pkhOutput = (sats: bigint, pkh: string) => {
  const amount = Buffer.alloc(8);
  amount.writeBigUInt64LE(sats);
  return `${amount.toString('hex')}1976a914${pkh}88ac`;
};

/** The guide's fenced CovenantVault source. */
function vault(doc: string, fence: string): string {
  const blocks = [...read(doc).matchAll(/^```(\w+)\n([\s\S]*?)^```/gm)];
  const found = blocks.filter((m) => m[1] === fence && /^\s*(?:export class|contract|type|module) CovenantVault\b/m.test(m[2]!));
  expect(found, `${doc}: CovenantVault snippets`).toHaveLength(1);
  return found[0]![2]!;
}

describe.each(GUIDES)('F-1422: CovenantVault in $doc', ({ doc, fence, ext }) => {
  const spend = (outputs: string): boolean => {
    const c = TestContract.fromSource(
      vault(doc, fence),
      { owner: ALICE.pubKey, recipient: RECIPIENT, minAmount: AMOUNT },
      `CovenantVault.runar.${ext}`,
    );
    c.setMockPreimageBytes({ outputHash: hash256(outputs) });
    return c.call('spend', { sig: signTestMessage(ALICE.privKey), txPreimage: '00'.repeat(181) }).success;
  };

  it('accepts exactly the configured recipient and amount', () => {
    expect(spend(p2pkhOutput(AMOUNT, RECIPIENT))).toBe(true);
  });

  it('rejects a different recipient', () => {
    expect(spend(p2pkhOutput(AMOUNT, OTHER))).toBe(false);
  });

  it('rejects a larger amount, a smaller amount and an added output', () => {
    expect(spend(p2pkhOutput(AMOUNT + 1n, RECIPIENT))).toBe(false);
    expect(spend(p2pkhOutput(AMOUNT - 1n, RECIPIENT))).toBe(false);
    expect(spend(p2pkhOutput(AMOUNT, RECIPIENT) + p2pkhOutput(1n, OTHER))).toBe(false);
  });

  it('does not describe the fixed amount as a minimum', () => {
    expect(read(doc)).not.toMatch(/minimum (?:amount|output)|at least `?min_?amount/i);
  });
});
