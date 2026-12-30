import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import {
  CONSENSUS_SPEND_CONTEXT,
  newConsensusSpend,
} from '../../packages/runar-testing/src/consensus-spend.js';
import { Tier, buildIrTiers, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * An arm of an `if` calls a private method that ends with a local nothing reads.
 *
 * That local stays on the stack at the end of the arm. When the other arm left
 * nothing, or something else, the lowering refused its own result: "conditional
 * needs 1 placeholder push(es) to balance a NON-EMPTY then arm", or "branch
 * result depth mismatch" for two locals against one. Nothing reads the local, so
 * the arm drops it.
 *
 * What this proves, per available tier, fold OFF and ON: the shapes below
 * compile to the bytes of the TS tier, and that script accepts and rejects what
 * the source says, on `@bsv/sdk` Spend under consensus rules. The expected
 * values are derived by hand from the source.
 *
 * One case is refused: an ANF file edited so that an arm writes two properties
 * and the other arm does not. A property slot is state, so it is not dropped.
 *
 * What it does NOT prove: anything about methods with `asm()`, where such a
 * local is refused (asm-operands-after-helper-call-execution-parity.test.ts),
 * nor about execution in stateful contracts.
 */

type N = bigint;
interface Shape {
  name: string;
  body: string;
  /** What `y` must equal for this `x`; null when no `y` is accepted. */
  want: (x: N) => N | null;
}

const HELPERS = `
  private tail(q: bigint): void { assert(q < 100n); const w: bigint = q + 9n; }
  private twice(q: bigint): void { this.tail(q); this.tail(q + 1n); }
  private arm(q: bigint): void { if (q > 1n) { this.tail(q); } else { assert(q < 50n); } }
  private val(q: bigint): bigint { const w: bigint = q + 1n; return q * 2n; }
  private pick(q: bigint): bigint { if (q > 2n) { this.tail(q); return q + 5n; } return this.val(q); }
  private f7(r: bigint): bigint { const v: bigint = 9n; const f7: bigint = r + 3n; return 7n; }
  private deep(w: bigint, a: bigint): void { this.viaF7(w + a); }
  private viaF7(e: bigint): void { const w: bigint = this.f7(e); }
  private g0(g1: bigint, e: bigint): bigint { for (let i: bigint = 0n; i < 2n; i++) { const g0: bigint = 8n; } return 9n; }
  private g1(g1: bigint): void { if (g1 > 6n) { this.g0(5n, 6n + g1); } else { this.g0(6n, 9n); let v: bigint = 6n; } assert(g1 < 50n); }
  private h0(r: bigint): bigint { assert((r * 8n) < 1000000n); return (8n + 7n); }
  private h1(e: bigint, h0: bigint): bigint { return (h0 + e); }
  private h2(w: bigint, a: bigint): void { const e: bigint = this.h1(7n, 9n); const c: bigint = this.h1(7n, (a * 8n)); assert(((w + (c * 5n)) + ((w - 1n) + (w * 9n))) < 1000000n); assert((w * 4n) < 1000000n); }
  private h3(b: bigint): void { const x: bigint = ((b > 2n ? 1n : this.h0(6n)) - (7n * b)); this.h2(1n, b); assert((b * 5n) < 1000000n); }`;

const SHAPES: Shape[] = [
  { name: 'the call in the then arm', body: 'if (x > 1n) { this.tail(x); } else { assert(x > -2n); } assert(x + 3n === y);', want: (x) => (x > -2n ? x + 3n : null) },
  { name: 'the call in the else arm', body: 'if (x > 1n) { assert(x < 5n); } else { this.tail(x); } assert(x + 3n === y);', want: (x) => (x < 5n ? x + 3n : null) },
  { name: 'after an earlier call that left the same local', body: 'this.tail(x); if (x > 1n) { assert(x < 5n); } else { this.tail(x); } assert(x + 3n === y);', want: (x) => (x < 5n ? x + 3n : null) },
  { name: 'one call against two', body: 'this.tail(x); if (x > 1n) { this.tail(x); } else { this.twice(x); } assert(x + 3n === y);', want: (x) => x + 3n },
  { name: 'a local of its own against the call', body: 'if (x > 1n) { const v: bigint = x - 3n; assert(v < 5n); } else { this.tail(x); } assert(x + 3n === y);', want: (x) => x + 3n },
  { name: 'the if in the called method', body: 'this.arm(x); assert(x + 3n === y);', want: (x) => x + 3n },
  { name: 'nested ifs', body: 'if (x > 1n) { if (x > 3n) { this.tail(x); } else { assert(x > 2n); } } else { this.twice(x); } assert(x + 3n === y);', want: (x) => (x === 2n ? null : x + 3n) },
  { name: 'in a loop', body: 'for (let i: bigint = 0n; i < 3n; i++) { if (x > i) { this.tail(x); } else { assert(i < 9n); } } assert(x + 3n === y);', want: (x) => x + 3n },
  { name: 'a call in one arm of a conditional value', body: 'this.val(x); const r: bigint = x > 1n ? this.val(x) : x + 7n; assert(r === y);', want: (x) => (x > 1n ? x * 2n : x + 7n) },
  { name: 'a local reassigned in the arm with the call', body: 'let r: bigint = x; if (x > 1n) { r = x + 1n; this.tail(x); } else { assert(x > -2n); } assert(r === y);', want: (x) => (x > 1n ? x + 1n : x > -2n ? x : null) },
  { name: 'a method that calls it before a return', body: 'const r: bigint = this.pick(x); assert(r === y);', want: (x) => (x > 2n ? x + 5n : x * 2n) },
  { name: 'a conditional value above leftovers of a loop', body: 'for (let i: bigint = 0n; i < 2n; i++) { this.deep(x + i, i); assert(i < 5n); } assert((x > 0n ? this.f7(x) : 1n) === y);', want: (x) => (x > 0n ? 7n : 1n) },
  { name: 'arms that leave different locals', body: 'let c: bigint = this.g0(x, x); this.g0(c, c); this.g1(c - 4n); assert(x + 3n === y);', want: (x) => x + 3n },
  { name: 'a shape that compiled before private calls stopped leaking slots', body: 'this.h3((x > 5n ? x : x)); if (x > 1n) { const v: bigint = (x - this.h0(x)); assert((v + 3n) < 1000000n); } else { this.h2((4n * x), this.h0(x)); } assert((x + 3n) === y);', want: (x) => x + 3n },
];
const SOURCE = `import { SmartContract, assert } from 'runar-lang';
class TailLocal extends SmartContract {
  constructor() { super(); }
${HELPERS}
${SHAPES.map((s, i) => `  public m${i}(x: bigint, y: bigint) { ${s.body} }`).join('\n')}
}
`;

/** Minimal push of a small script number. */
function pushNum(n: bigint): string {
  if (n === 0n) return '00';
  if (n === -1n) return '4f';
  if (n > 0n && n <= 16n) return (0x50 + Number(n)).toString(16);
  if (n < 0n && n > -128n) return '01' + (0x80 + Number(-n)).toString(16);
  throw new Error('pushNum only handles -127..16');
}

/** `@bsv/sdk` Spend under consensus rules; a thrown validation error is a failed spend. */
function accepts(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false;
  }
}

/** The spends on which the script and the source disagree. */
function disagreements(hex: string): string[] {
  const out: string[] = [];
  SHAPES.forEach((s, i) => {
    for (let x = -3n; x <= 5n; x++) {
      const want = s.want(x);
      const at = want ?? x + 3n;
      for (const y of [at - 1n, at, at + 1n]) {
        if (accepts(hex, pushNum(x) + pushNum(y) + pushNum(BigInt(i))) !== (y === want)) {
          out.push(`${s.name}: x=${x} y=${y} must ${y === want ? 'accept' : 'reject'}`);
        }
      }
    }
  });
  return out;
}

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);

let dir = '';
let file = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'tail-local-'));
  file = join(dir, 'TailLocal.runar.ts');
  writeFileSync(file, SOURCE);
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('an unread last local of a private method called in one arm -- seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const [label, off] of [['fold OFF', true], ['fold ON', false]] as const) {
    for (const tier of TIERS) {
      it(`${tier.id} emits the bytes of TS, and they execute as the source (${label})`, () => {
        const hex = compileHex(off ? foldOff(tier) : tier, file);
        expect(disagreements(hex)).toEqual([]);
        const ts = compile(SOURCE, { fileName: 'TailLocal.runar.ts', disableConstantFolding: off });
        expect(hex).toBe(ts.scriptHex);
      }, 240_000);
    }
  }

  // No source reaches this: the ANF of an `if` whose arms write properties
  // declares them as results. The edit removes that and one of the writes.
  describe('a property that only one arm writes is not dropped (--ir input)', () => {
    type Arm = { name: string; value: Record<string, unknown> }[];
    const damaged = (): string => {
      const r = compile(`import { StatefulSmartContract } from 'runar-lang';
class Props extends StatefulSmartContract {
  a: bigint; b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  public go(x: bigint, flag: bigint) {
    if (flag > 0n) { this.a = x + 1n; this.b = x + 2n; } else { this.a = x + 3n; this.b = x + 4n; }
    this.addOutput(1000n, this.a, this.b);
  }
}
`, { fileName: 'Props.runar.ts', disableConstantFolding: true });
      const anf = JSON.parse(JSON.stringify(r.anf, (_k, v) => (typeof v === 'bigint' ? Number(v) : v)));
      const nodes = anf.methods
        .flatMap((m: { body: Arm }) => m.body)
        .map((b: Arm[number]) => b.value)
        .filter((v: { kind: string; results?: string[] }) => v.kind === 'if' && (v.results?.length ?? 0) > 0);
      expect(nodes).toHaveLength(1);
      const node = nodes[0] as { then: Arm; else: Arm; results?: string[] };
      for (const arm of ['then', 'else'] as const) {
        const block = node[arm].findIndex((b) => b.name.startsWith('__merge$'));
        expect(block).toBeGreaterThan(0);
        node[arm] = node[arm].slice(0, block);
      }
      delete node.results;
      node.else[node.else.length - 1] = { name: 't900', value: { kind: 'load_const', value: 7 } };
      return JSON.stringify(anf);
    };
    for (const tier of buildIrTiers().filter((t) => t.cmd !== null)) {
      it(`${tier.id} refuses`, () => {
        const p = join(dir, 'Props.anf.json');
        writeFileSync(p, damaged());
        expect(() => compileHex(tier, p)).toThrow(/branch.*(depth|layout).*mismatch|placeholder push|the write would be lost/i);
      }, 240_000);
    }
  });
});
