/**
 * F-1435: what the testing guide, the changelog and the construct ledger say
 * about rebound locals must match what the compiler does.
 *
 * The guide listed gates that catch the branch-merged-locals bug "as a class".
 * Two neighbours got past them: two sequential ifs that each rebind two locals
 * (refused since F-0031) and a local a loop rebinds without reading it first
 * (F-0032, open when this test was written).
 *
 * Proves: for one contract per shape, compiled by the TypeScript tier in both
 * fold modes and executed on @bsv/sdk's Spend, the ledger row and the two
 * documents say "open" exactly while the script is wrong. Fixing F-0032 turns
 * this red until the notes are removed; that is intended.
 * Does not prove: the other six tiers, or any shape other than these two.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../packages/runar-testing/src/consensus-spend.js';

const ROOT = resolve(__dirname, '..');
const { LockingScript, UnlockingScript } = createRequire(resolve(ROOT, 'packages/runar-testing/package.json'))(
  '@bsv/sdk',
) as typeof import('@bsv/sdk');
const read = (p: string) => readFileSync(resolve(ROOT, p), 'utf8');

const contract = (params: string, body: string) => `import { SmartContract, assert } from 'runar-lang';
class C extends SmartContract {
  constructor() { super(); }
  public unlock(${params}, p: bigint, q: bigint) {
    ${body}
    assert(x === p);
    assert(y === q);
  }
}
`;

const push = (n: number) => (n === 0 ? '00' : (0x50 + n).toString(16));
function accepts(locking: string, args: number[]): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(locking),
      unlockingScript: UnlockingScript.fromHex(args.map(push).join('')),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false;
  }
}

/** True when some fold mode emits a script that accepts anything but exactly `want`. */
function miscompiles(source: string, args: number[], want: [number, number]): boolean {
  return [false, true].some((disableConstantFolding) => {
    const r = compile(source, { fileName: 'C.runar.ts', disableConstantFolding });
    if (!r.success) return false; // refused: no script to spend
    const got: string[] = [];
    for (let p = 0; p <= 10; p++) {
      for (let q = 0; q <= 10; q++) if (accepts(r.scriptHex!, [...args, p, q])) got.push(`${p},${q}`);
    }
    return got.join(' ') !== want.join(',');
  });
}

const LOOP = contract('step: bigint', 'let x = 0n; let y = 0n;\n    for (let i = 0n; i < 2n; i++) { x = step + i; y = y + x; }');
const IFS = contract(
  'a: bigint, b: bigint, e: boolean',
  `let x = a; let y = b;
    x = x + 1n; if (e) { y = y * 2n; x = x + y; }
    x = x + 1n; if (e) { y = y * 2n; x = x + y; }`,
);
const CONTROL = contract('step: bigint', 'let x = 0n; let y = 0n;\n    for (let i = 0n; i < 2n; i++) { const t = step + i; x = x + t; y = y + t; }');

const row = (id: string) =>
  (JSON.parse(read('conformance/construct-ledger.json')).constructs as { id: string; status?: string }[]).find((r) => r.id === id);

describe('F-1435: claims about rebound locals match the compiler', () => {
  it('control: the harness accepts a loop that reads its locals first', () => {
    expect(miscompiles(CONTROL, [1], [3, 3])).toBe(false);
  });

  it('sequential ifs rebinding two locals emit no wrong script, and the ledger cites the evidence', () => {
    expect(miscompiles(IFS, [0, 1, 1], [8, 4])).toBe(false);
    expect(row('sequential-if-rebind-k2')).toBeDefined();
    expect(row('sequential-if-rebind-k2')!.status).toBeUndefined();
  });

  it('a loop rebind without a read first is reported open exactly while it is wrong', () => {
    const open = miscompiles(LOOP, [1], [2, 3]);
    expect(row('loop-rebind-without-read-first')).toBeDefined();
    expect(row('loop-rebind-without-read-first')!.status === 'UNCOVERED', 'ledger row').toBe(open);
    for (const doc of ['docs/testing-guide.md', 'CHANGELOG.md']) {
      expect(read(doc).includes('loop-rebind-without-read-first'), doc).toBe(open);
    }
  });

  it('the guide does not claim the whole class is caught', () => {
    expect(read('docs/testing-guide.md')).not.toMatch(/as a \*class\*/);
  });
});
