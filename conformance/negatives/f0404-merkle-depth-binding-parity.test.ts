import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, Spend, UnlockingScript } from '@bsv/sdk';
import { buildIrTiers, buildSourceTiers, compileHex, judge, type Tier } from './tier-harness.js';

/**
 * F-0404: the depth of merkleRootSha256 / merkleRootHash256 /
 * merkleRootPoseidon2KB is compiled into the script, so it must be an integer
 * literal. Every tier with Merkle codegen looked the depth up by binding NAME
 * in a table (Zig: in the enclosing method's body), and nothing ended an entry
 * when the name was bound again. From source, a helper that takes the depth as
 * a parameter compiled with whatever literal the CALLER had bound to the same
 * temp name: `this.v(leaf, proof, idx, dd)` with a runtime `dd` became a
 * depth-9 proof because the caller's `t3` was a 9, and `dd` was dropped.
 *
 * The rule now: the last binding of the depth's name before the call, in the
 * call's own body, is an integer literal, and nothing nested in between binds
 * the name.
 *
 * Proves: the six tiers with Merkle codegen refuse each stale shape with the
 * existing "compile-time constant" text and compile the neighbours to one hex,
 * which verifies an honest proof of the literal's depth and refuses a wrong
 * root. The Java tier refuses the family by policy and is not in the matrix.
 * Does not prove: anything about programs that pass a literal depth directly
 * beyond the two spent here. Locally the Zig rows use whatever zig-out binary
 * is on disk.
 */

type B = { name: string; value: Record<string, unknown> };
const b = (name: string, kind: string, value: Record<string, unknown> = {}): B => ({ name, value: { kind, ...value } });
const lit = (name: string, value: unknown) => b(name, 'load_const', { value });
const param = (name: string, p: string) => b(name, 'load_param', { name: p });
const merkle = (name: string, depth: string, index = 'i') =>
  b(name, 'call', { func: 'merkleRootSha256', args: ['l', 'p', index, depth] });
const ARGS = [param('l', 'leaf'), param('p', 'proof'), param('i', 'idx')];
/** Assert the root `m` against the `root` parameter. */
const check = (m: string, n = ''): B[] => [
  param(`w${n}`, 'root'), b(`q${n}`, 'bin_op', { op: '===', left: m, right: `w${n}`, result_type: 'bytes' }), b(`a${n}`, 'assert', { value: `q${n}` }),
];
const P = (name: string, type: string) => ({ name, type });
const PROOF = [P('leaf', 'ByteString'), P('proof', 'ByteString'), P('idx', 'bigint'), P('root', 'ByteString')];
const program = (body: B[], helpers: unknown[] = []) => JSON.stringify({
  contractName: 'M', parentClass: 'SmartContract', properties: [],
  methods: [
    { name: 'constructor', params: [], isPublic: false, body: [b('t0', 'call', { func: 'super', args: [] })] },
    ...helpers,
    { name: 'go', params: PROOF, isPublic: true, body },
  ],
});
const helper = (name: string, params: unknown[], body: B[]) => ({ name, params, isPublic: false, body });
const call = (name: string, method: string, args: string[]) => b(name, 'method_call', { object: 'this', method, args });
/** A last assert for programs whose Merkle check is in a helper or loop. */
const END = [lit('e', true), b('ea', 'assert', { value: 'e' })];
const loop = (body: B[], iterVar = 'k') => b('lp', 'loop', { count: 2, start: 0, step: 1, iterVar, body });

const REFUSED: [string, string][] = [
  ['the depth name is bound again to a parameter', program([...ARGS, lit('d', 9), param('d', 'idx'), merkle('m', 'd'), ...check('m')])],
  ['the depth is a boolean literal', program([...ARGS, lit('d', true), merkle('m', 'd'), ...check('m')])],
  ['the depth is a parameter', program([...ARGS, merkle('m', 'idx'), ...check('m')])],
  [
    'a helper binds the depth name to its parameter, the caller to a literal',
    program(
      [...ARGS, param('r', 'root'), lit('d', 9), b('s', 'bin_op', { op: '+', left: 'i', right: 'd' }), b('g', 'bin_op', { op: '>', left: 's', right: 'i' }), b('h', 'assert', { value: 'g' }),
        param('z', 'idx'), call('c', 'v', ['l', 'p', 'i', 'r', 'z']), ...END],
      [helper('v', [P('leaf_', 'ByteString'), P('proof_', 'ByteString'), P('idx_', 'bigint'), P('root_', 'ByteString'), P('depth_', 'bigint')], [
        param('l', 'leaf_'), param('p', 'proof_'), param('i', 'idx_'), param('d', 'depth_'), merkle('m', 'd'),
        param('w', 'root_'), b('q', 'bin_op', { op: '===', left: 'm', right: 'w', result_type: 'bytes' }), b('a', 'assert', { value: 'q' }),
      ])],
    ),
  ],
  [
    'the caller binds the depth name to a parameter, a helper to a literal',
    program(
      [...ARGS, param('d', 'idx'), param('z', 'idx'), call('c', 'v', ['z']), merkle('m', 'd'), ...check('m')],
      [helper('v', [P('x', 'bigint')], [param('y', 'x'), lit('d', 9), b('g', 'bin_op', { op: '<', left: 'y', right: 'd' }), b('h', 'assert', { value: 'g' })])],
    ),
  ],
  ['a loop body reads a literal bound outside it', program([lit('d', 4), loop([...ARGS, merkle('m', 'd'), ...check('m')]), ...END])],
  ['a loop body binds the depth name again', program([lit('d', 4), loop([...ARGS, param('d', 'idx'), merkle('m', 'd'), ...check('m')]), ...END])],
  ['the loop iterator has the depth name', program([lit('d', 4), loop([...ARGS, merkle('m', 'd'), ...check('m')], 'd'), ...END])],
  ['a loop between the literal and the call binds the depth name', program([...ARGS, lit('d', 4), loop([lit('d', 5), b('g', 'bin_op', { op: '>', left: 'd', right: 'k' }), b('h', 'assert', { value: 'g' })]), merkle('m', 'd'), ...check('m')])],
  [
    'an if between the literal and the call binds the depth name',
    program([...ARGS, lit('d', 4), param('x', 'idx'), lit('y', 2), b('c', 'bin_op', { op: '>', left: 'x', right: 'y' }),
      b('f', 'if', { cond: 'c', then: [lit('d', 5)], else: [lit('d', 6)], results: ['d'] }), merkle('m', 'd'), ...check('m')]),
  ],
];

/** [name, program, depth of the honest proof] */
const ACCEPTED: [string, string, number][] = [
  ['a literal depth', program([...ARGS, lit('d', 2), merkle('m', 'd'), ...check('m')]), 2],
  ['the depth name is bound again to another literal', program([...ARGS, lit('d', 9), lit('d', 2), merkle('m', 'd'), ...check('m')]), 2],
  ['a loop body binds its own literal under a name used outside', program([lit('d', 4), loop([...ARGS, lit('d', 2), merkle('m', 'd'), ...check('m')]), ...END]), 2],
  [
    'a helper called between the literal and the call binds the depth name',
    program(
      [...ARGS, lit('d', 2), param('z', 'idx'), call('c', 'v', ['z']), merkle('m', 'd'), ...check('m')],
      [helper('v', [P('x', 'bigint')], [param('y', 'x'), lit('d', 9), b('g', 'bin_op', { op: '<', left: 'y', right: 'd' }), b('h', 'assert', { value: 'g' })])],
    ), 2,
  ],
  ['the depth binding is read after the call', program([...ARGS, lit('d', 2), merkle('m', 'd'), ...check('m'), param('x', 'idx'), b('g', 'bin_op', { op: '<', left: 'x', right: 'd' }), b('h', 'assert', { value: 'g' })]), 2],
  ['two calls share the depth binding', program([...ARGS, lit('d', 2), merkle('m', 'd'), ...check('m'), param('l', 'leaf'), param('p', 'proof'), param('i', 'idx'), merkle('n', 'd'), ...check('n', '2')]), 2],
  ['the depth binding is also the index', program([...ARGS, lit('d', 1), merkle('m', 'd', 'd'), ...check('m')]), 1],
];

const SOURCE = (body: string) => `import { SmartContract, assert, merkleRootSha256 } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class M extends SmartContract {
  readonly root: ByteString;
  constructor(root: ByteString) { super(root); this.root = root; }
  private v(leaf: ByteString, proof: ByteString, idx: bigint, depth: bigint): boolean {
    return merkleRootSha256(leaf, proof, idx, depth) === this.root;
  }
  ${body}
}
`;
const REFUSED_SOURCE: [string, string][] = [
  ['a runtime depth through a helper, a 9 on the caller\'s temp', SOURCE('public go(leaf: ByteString, proof: ByteString, idx: bigint, dd: bigint) { assert(idx + 0n + 9n > 0n); assert(this.v(leaf, proof, idx, dd)); }')],
  ['a literal depth through a helper', SOURCE('public go(leaf: ByteString, proof: ByteString, idx: bigint) { assert(this.v(leaf, proof, idx, 4n)); }')],
];

const merkleTiers = (ts: Tier[]) => ts.filter((t) => t.id !== 'java' && t.cmd !== null);
const IR = merkleTiers(buildIrTiers());
const SRC = merkleTiers(buildSourceTiers());
const WANT = /must be a compile-time constant integer literal/;

let dir = '';
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0404-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
const write = (file: string, text: string): string => {
  const path = join(mkdtempSync(join(dir, 'c-')), file);
  writeFileSync(path, text);
  return path;
};
const each = (ts: Tier[], f: (t: Tier) => string): Record<string, string> => Object.fromEntries(ts.map((t) => [t.id, f(t)]));
const refusal = (t: Tier, path: string): string => {
  const j = judge(t, path);
  if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path).slice(0, 200)}`;
  return WANT.test(j.diag) ? 'refused' : `wrong diagnostic: ${j.diag.slice(-300)}`;
};

const sha = (x: Buffer) => createHash('sha256').update(x).digest();
/** An honest proof of `depth` levels for leaf index `idx`. */
function proofOf(depth: number, idx: number): { leaf: Buffer; proof: Buffer; root: Buffer } {
  const leaf = sha(Buffer.from('leaf'));
  let node = leaf;
  const siblings: Buffer[] = [];
  for (let level = 0; level < depth; level++) {
    const s = sha(Buffer.from(`s${level}`));
    siblings.push(s);
    node = sha((idx >> level) & 1 ? Buffer.concat([s, node]) : Buffer.concat([node, s]));
  }
  return { leaf, proof: Buffer.concat(siblings), root: node };
}
const push = (x: Buffer): string => (x.length < 0x4c ? '' : '4c') + x.length.toString(16).padStart(2, '0') + x.toString('hex');
function spends(lockingHex: string, unlockingHex: string): string {
  try {
    const ok = new Spend({
      sourceTXID: '00'.repeat(32), sourceOutputIndex: 0, sourceSatoshis: 1, lockingScript: LockingScript.fromHex(lockingHex),
      transactionVersion: 2, otherInputs: [], outputs: [], inputIndex: 0, unlockingScript: UnlockingScript.fromHex(unlockingHex),
      inputSequence: 0xffffffff, lockTime: 0,
    }).validate();
    return ok ? 'accepted' : 'rejected';
  } catch (e) {
    return `rejected: ${(e as Error).message.slice(0, 80)}`;
  }
}

describe('F-0404: a Merkle depth is the literal bound to it, never a stale one', () => {
  it('has the TS tier and at least one peer', () => {
    for (const ts of [IR, SRC]) {
      expect(ts.find((t) => t.id === 'ts')).toBeDefined();
      expect(ts.length).toBeGreaterThanOrEqual(2);
    }
  });

  for (const [name, src] of REFUSED_SOURCE) {
    it(`source, refused: ${name}`, () => {
      const path = write('M.runar.ts', src);
      expect(each(SRC, (t) => refusal(t, path))).toEqual(each(SRC, () => 'refused'));
    }, 600_000);
  }

  for (const [name, ir] of REFUSED) {
    it(`--ir, refused: ${name}`, () => {
      const path = write('m.ir.json', ir);
      expect(each(IR, (t) => refusal(t, path))).toEqual(each(IR, () => 'refused'));
    }, 600_000);
  }

  for (const [name, ir, depth] of ACCEPTED) {
    it(`--ir, compiled: ${name}`, () => {
      const path = write('m.ir.json', ir);
      const got = each(IR, (t) => {
        const j = judge(t, path);
        return j.verdict === 'accepted' ? compileHex(t, path) : `REFUSED: ${j.diag.slice(-300)}`;
      });
      expect(got).toEqual(each(IR, () => got.ts!));
      const { leaf, proof, root } = proofOf(depth, 1);
      const unlock = (r: Buffer) => push(leaf) + push(proof) + '51' + push(r);
      expect(spends(got.ts!, unlock(root))).toBe('accepted');
      expect(spends(got.ts!, unlock(sha(root)))).toMatch(/^rejected/);
    }, 600_000);
  }
});
