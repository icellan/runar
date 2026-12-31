import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Transaction } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import type { RunarArtifact } from '../../packages/runar-ir-schema/src/index.js';
import {
  testKey,
  validateContractInput,
} from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { REPO, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * Assigning a FixedArray property as a whole (`this.a = <array>`).
 *
 * Pass 3b turns `a: FixedArray<bigint, 2>` into `a__0` and `a__1`. A write to
 * `a` itself reached none of them. When the value was an array literal, stack
 * lowering failed by accident. When it came out of a conditional
 * (`this.a = c ? [x, x] : [1n, 1n]`, an array returned from both arms of a
 * helper's `if`) TS, Rust, Python, Ruby and Java compiled it, all to the same
 * script, and the write was dropped:
 *
 *   - next to another state write, the script demanded the OLD array in the next
 *     output, so the honest spend was rejected (`DROPPED` below);
 *   - as the method's only state write, the method was classified terminal and
 *     got no continuation check at all, so anyone could take the coins
 *     (`DRAINED` below).
 *
 * Every tier now refuses the statement in pass 3b with one sentence.
 *
 * Zig refused the statement already, but typed an array value `unknown`, so it
 * alone compiled `this.c = c ? [x, x] : [1n, 1n]` for a bigint `c` and stored
 * the literal's last element (`SCALAR` rows).
 *
 * What this proves: per tier, every row is refused for that reason; the scripts
 * emitted before the fix (pinned) behave as described, executed on `@bsv/sdk`
 * Spend; and the element-by-element rewrite compiles to one script in all tiers
 * and accepts exactly the source's next state.
 *
 * What it does NOT prove: anything about arrays held in a local and passed to
 * checkMultiSig, or about whole-array writes in a constructor, whose body is not
 * compiled (spec/grammar.md).
 *
 * Locally the Zig rows fail until compilers/zig/zig-out/bin/runar-zig is
 * rebuilt from this source (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);

const sentence = (prop: string) =>
  `cannot reassign entire FixedArray property '${prop}' (only element writes are supported)`;

/** Without the wrapping some tiers apply to long diagnostics. */
const flat = (s: string) => s.replace(/\s+/g, ' ');

const TERNARY = '(x > 5n) ? [x, x] : [1n, 1n]';

const stateful = (name: string, body: string, members = '') =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  a: FixedArray<bigint, 2> = [0n, 0n];
  b: FixedArray<bigint, 2> = [4n, 5n];
  g: FixedArray<FixedArray<bigint, 2>, 2> = [[0n, 0n], [2n, 3n]];
  c: bigint = 0n;
  constructor() { super(); }
${members}
  public m(x: bigint) {
    ${body}
  }
}
`;

interface Row {
  id: string;
  body: string;
  members?: string;
  prop?: string;
}

const WHOLE: Row[] = [
  // Compiled by five tiers before the fix.
  { id: 'Ternary', body: `this.a = ${TERNARY}; this.c = x;` },
  { id: 'TernaryOnlyWrite', body: `this.a = ${TERNARY}; assert(x > 0n);` },
  { id: 'TernaryLocal', body: `const t = ${TERNARY}; this.a = t; this.c = x;` },
  { id: 'TernaryNested', body: 'this.a = (x > 5n) ? ((x > 7n) ? [x, x] : [2n, 2n]) : [1n, 1n]; this.c = x;' },
  { id: 'TernaryLengths', body: 'this.a = (x > 5n) ? [x, x] : [1n]; this.c = x;' },
  { id: 'TernaryInIf', body: `if (x > 2n) { this.a = ${TERNARY}; } this.c = x;` },
  { id: 'TernaryInLoop', body: `for (let i = 0n; i < 2n; i++) { this.a = ${TERNARY}; } this.c = x;` },
  { id: 'TernaryThenElement', body: `this.a = ${TERNARY}; this.a[0n] = 9n; this.c = x;` },
  {
    id: 'TernaryGrid',
    body: 'this.g = (x > 5n) ? [[x, x], [x, x]] : [[1n, 1n], [1n, 1n]]; this.c = x;',
    prop: 'g',
  },
  {
    id: 'HelperReturnsTernary',
    body: 'this.a = this.mk(x); this.c = x;',
    members: `  private mk(x: bigint) { return ${TERNARY}; }`,
  },
  {
    id: 'HelperReturnsInIf',
    body: 'this.a = this.mk(x); this.c = x;',
    members: '  private mk(x: bigint) { if (x > 5n) { return [x, x]; } else { return [1n, 1n]; } }',
  },
  {
    id: 'HelperWrites',
    body: 'this.wr(x); this.c = x;',
    members: `  private wr(x: bigint): void { this.a = ${TERNARY}; }`,
  },
  // Refused before the fix too, but by a later pass and for another reason.
  { id: 'Literal', body: 'this.a = [x, x]; this.c = x;' },
  { id: 'LiteralLocal', body: 'const t = [x, x]; this.a = t; this.c = x;' },
  { id: 'LiteralIfElse', body: 'if (x > 5n) { this.a = [x, x]; } else { this.a = [1n, 1n]; } this.c = x;' },
  { id: 'LiteralGrid', body: 'this.g = [[x, x], [1n, 1n]]; this.c = x;', prop: 'g' },
  { id: 'OtherProperty', body: 'this.a = this.b; this.c = x;' },
  { id: 'TernaryOfProperties', body: 'this.a = (x > 5n) ? this.b : this.a; this.c = x;' },
  { id: 'SubArray', body: 'this.a = this.g[1n]; this.c = x;' },
];

/** `this.g[0n] = <array>`: a whole sub-array. Already refused by every tier. */
const SUB_ARRAY: Row[] = [
  { id: 'SubLiteral', body: 'this.g[0n] = [x, x]; this.c = x;' },
  { id: 'SubTernary', body: `this.g[0n] = ${TERNARY}; this.c = x;` },
];

/** An array value where a bigint is due. Only Zig compiled these. */
const SCALAR: Row[] = [
  { id: 'ScalarTernary', body: `this.c = ${TERNARY};` },
  { id: 'ScalarLocal', body: `const t = ${TERNARY}; this.c = t;` },
  {
    id: 'ScalarHelper',
    body: 'this.c = this.mk(x);',
    members: '  private mk(x: bigint) { if (x > 5n) { return [x, x]; } return [1n, 1n]; }',
  },
];

/**
 * A local declared as a FixedArray. Zig used to rely on `unknown` differing from
 * the declared type to refuse it at checkMultiSig, and compiled it elsewhere.
 */
const LOCAL: Row[] = [
  { id: 'LocalConst', body: 'const t: FixedArray<bigint, 2> = [x, x]; this.c = x;' },
  { id: 'LocalLet', body: 'let t: FixedArray<bigint, 2> = [x, x]; this.c = x;' },
];

const multisig = (keys: string) =>
  `import { SmartContract, assert, checkMultiSig } from 'runar-lang';
import type { FixedArray, PubKey, Sig } from 'runar-lang';
class Multi extends SmartContract {
  constructor() { super(); }
  public m(s1: Sig, s2: Sig, p1: PubKey, p2: PubKey) {
    ${keys} = [p1, p2];
    assert(checkMultiSig([s1, s2], keys));
  }
}
`;

/** The other surfaces: ArraySet with `slots[i] = v` replaced. Java has no FixedArray syntax. */
const SURFACES: { ext: string; from: string; to: string }[] = [
  { ext: 'sol', from: 'this.slots[i] = v;', to: 'this.slots = [v, v, i, i];' },
  { ext: 'sol', from: 'this.slots[i] = v;', to: 'this.slots = i > 5 ? [v, v, i, i] : [1, 1, 1, 1];' },
  { ext: 'move', from: 'self.slots[i] = v;', to: 'self.slots = [v, v, i, i];' },
  { ext: 'go', from: 'c.Slots[i] = v', to: 'c.Slots = [4]runar.Int{v, v, i, i}' },
  { ext: 'rs', from: 'self.slots[i] = v;', to: 'self.slots = [v, v, i, i];' },
  { ext: 'py', from: 'self.slots[i] = v', to: 'self.slots = [v, v, i, i]' },
  { ext: 'py', from: 'self.slots[i] = v', to: 'self.slots = [v, v, i, i] if i > 5 else [1, 1, 1, 1]' },
  { ext: 'zig', from: 'self.slots[i] = v;', to: 'self.slots = .{ v, v, i, i };' },
  { ext: 'rb', from: '@slots[i] = v', to: '@slots = [v, v, i, i]' },
  { ext: 'rb', from: '@slots[i] = v', to: '@slots = i > 5 ? [v, v, i, i] : [1, 1, 1, 1]' },
];

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/** The rewrite the diagnostic asks for, next to a scalar write. */
const HONEST = `import { StatefulSmartContract } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class Honest extends StatefulSmartContract {
  a: FixedArray<bigint, 2> = [0n, 0n];
  c: bigint = 0n;
  constructor() { super(); }
  public m(x: bigint) {
    this.a[0n] = (x > 5n) ? x : 1n;
    this.a[1n] = (x > 5n) ? x : 1n;
    this.c = x;
  }
}
`;

/** The same method with the array as its only state write. */
const HONEST_ONLY = `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class HonestOnly extends StatefulSmartContract {
  a: FixedArray<bigint, 2> = [0n, 0n];
  constructor() { super(); }
  public m(x: bigint) {
    this.a[0n] = (x > 5n) ? x : 1n;
    this.a[1n] = (x > 5n) ? x : 1n;
    assert(x > 0n);
  }
}
`;

/**
 * What TS, Rust, Python, Ruby and Java emitted, fold OFF, for HONEST with the
 * two element writes spelled `this.a = (x > 5n) ? [x, x] : [1n, 1n];`.
 */
const DROPPED =
  '61ab7676aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f51' +
  '7f517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c' +
  '7e7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d' +
  '9495937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f8292' +
  '7f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c' +
  '7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b' +
  '07029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905' +
  '608b9218ad7601687f77820134947f75517f7c01007e817602fd009f6375677602fe009c6375547f77677602ff009c6375587f776775527f77686868' +
  '55798252947b7c7f8201199d517f75016a880261ab7c7e8869768254947f7701007e8101439d7601687f7782012c947f758258947f75820118947f77' +
  '587f7c817c587f7c817c81557955a06355795679776751517768567a7b755479820134947f77587f758156797ca269537a5880537a58807e7c58807e' +
  '5279547a7c7558806b5379016a7e7c7e827602fd009f635280517f756776030000019f635380527f7501fd7c7e67760500000000019f635580547f75' +
  '01fe7c7e675980587f7501ff7c7e6868687c7e6c7c7eaa7b820128947f7701207f75877777';

/** The same for HONEST_ONLY: no continuation check. */
const DRAINED =
  '76ab76aa517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f517f' +
  '517f517f517f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e' +
  '7c7e7c7e7c7e7c7e01007e818b21414136d08c5ed2bf3ba048afe6dcaebafeffffffffffffffffffffffffffffff007d97785296789f527952798d94' +
  '95937782927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f' +
  '82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f82927f7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e' +
  '7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e7c7e827c7e23022079be667ef9dcbbac55a06295ce870b07' +
  '029bfcdb2dce28d959f2815b16f81798027c7e827c7e01307c7e01437e21038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c190560' +
  '8b9218ad69768254947f7701007e8101439d01687f7782012c947f758258947f758260947f77587f7c817c81527955a0635279537977675151776853' +
  '7a00a0777777';

function artifactOf(src: string, fileName: string): RunarArtifact {
  const r = compile(src, { fileName, disableConstantFolding: true });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.artifact;
}

/** Deploy `artifact`, call `m(9)` with `opts`, and return the script's verdict. */
async function spend(artifact: RunarArtifact, opts: Record<string, unknown>): Promise<string> {
  const key = testKey('alice');
  const signer = new LocalSigner(key.privKey);
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: key.privKey.slice(0, 64),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(key.pubKey),
  });
  const contract = new RunarContract(artifact, []);
  await contract.deploy(provider, signer, { satoshis: 10_000 });
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);
  try {
    // MockProvider runs every broadcast through Spend and throws on a rejection.
    await contract.call('m', [9n], provider, signer, opts);
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  const tx = Transaction.fromHex(provider.getBroadcastedTxs()[1]!);
  return validateContractInput(tx, 0, deployTx, 0) ? 'accepted' : 'rejected';
}

/** The script's own final check failed, as opposed to a spend that could not be built. */
const SCRIPT_REJECTION = /Script evaluation error: The top stack element must be truthy/;

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'fixedarray-whole-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(file: string, src: string): string {
  const sub = join(dir, `c${n++}`);
  mkdirSync(sub);
  const p = join(sub, file);
  writeFileSync(p, src);
  return p;
}

describe('a FixedArray property is not assignable as a whole, in any tier', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TIERS.find((t) => t.id === 'ts')).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const r of WHOLE) {
    describe(`${r.id}: ${r.body}`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses it`, () => {
          const { verdict, diag } = judge(tier, write(`${r.id}.runar.ts`, stateful(r.id, r.body, r.members)));
          expect(verdict).toBe('rejected');
          expect(flat(diag)).toContain(sentence(r.prop ?? 'a'));
        }, 240_000);
      }
    });
  }

  for (const s of SURFACES) {
    describe(`.runar.${s.ext}: ${s.to}`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses it`, () => {
          const file = `ArraySet.runar.${s.ext}`;
          const src = readFileSync(join(REPO, 'conformance/tests/state-array-set', file), 'utf-8');
          expect(src).toContain(s.from);
          const { verdict, diag } = judge(tier, write(file, src.replace(s.from, s.to)));
          expect(verdict).toBe('rejected');
          expect(flat(diag)).toContain(sentence('slots'));
        }, 240_000);
      }
    });
  }

  for (const r of SUB_ARRAY) {
    describe(`${r.id}: ${r.body}`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses it`, () => {
          const { verdict, diag } = judge(tier, write(`${r.id}.runar.ts`, stateful(r.id, r.body)));
          expect(verdict).toBe('rejected');
          expect(flat(diag)).toContain('Cannot assign to a nested FixedArray sub-array as a whole');
        }, 240_000);
      }
    });
  }

  for (const r of SCALAR) {
    describe(`${r.id}: ${r.body}`, () => {
      for (const tier of TIERS) {
        it(`${tier.id} refuses it in the type checker`, () => {
          const { verdict, diag } = judge(tier, write(`${r.id}.runar.ts`, stateful(r.id, r.body, r.members)));
          expect(verdict).toBe('rejected');
          expect(flat(diag)).toMatch(/type '(bigint\[\]|FixedArray)' is not assignable to type 'bigint'/i);
        }, 240_000);
      }
    });
  }
});

describe('an array held in a local', () => {
  const REFUSED = /local variable '?\w*'? ?cannot be a FixedArray|FixedArray is not allowed as a local variable type/i;

  for (const r of LOCAL) {
    for (const tier of TIERS) {
      it(`${tier.id} refuses it when declared: ${r.body}`, () => {
        const { verdict, diag } = judge(tier, write(`${r.id}.runar.ts`, stateful(r.id, r.body)));
        expect(verdict).toBe('rejected');
        expect(flat(diag)).toMatch(REFUSED);
      }, 240_000);
    }
  }

  for (const tier of TIERS) {
    it(`${tier.id} refuses a declared one passed to checkMultiSig`, () => {
      const { verdict, diag } = judge(tier, write('Multi.runar.ts', multisig('const keys: FixedArray<PubKey, 2>')));
      expect(verdict).toBe('rejected');
      expect(flat(diag)).toMatch(REFUSED);
    }, 240_000);

    it(`${tier.id} still compiles an undeclared one passed to checkMultiSig, to the reference script`, () => {
      const src = multisig('const keys');
      expect(compileHex(tier, write('Multi.runar.ts', src))).toBe(compile(src, { fileName: 'Multi.runar.ts' }).artifact!.script);
    }, 240_000);
  }
});

describe('executed on @bsv/sdk Spend', () => {
  const honest = () => artifactOf(HONEST, 'Honest.runar.ts');
  const honestOnly = () => artifactOf(HONEST_ONLY, 'HonestOnly.runar.ts');

  it('before the fix the script rejected the state the source computes and accepted the old array', async () => {
    // DROPPED was recorded before the compiler added `_spentOutpointHash` to the state.
    const now = honest();
    const dropped = {
      ...now,
      script: DROPPED,
      stateFields: now.stateFields!.filter((f) => f.name !== '_spentOutpointHash'),
    };
    expect(await spend(dropped, { newState: { a: [9n, 9n], c: 9n } })).toMatch(SCRIPT_REJECTION);
    expect(await spend(dropped, { newState: { a: [0n, 0n], c: 9n } })).toBe('accepted');
  }, 120_000);

  it('before the fix, as the only state write, the method let the caller send the coins anywhere', async () => {
    const base = honestOnly();
    const m = base.abi.methods[0]!;
    const drained: RunarArtifact = {
      ...base,
      script: DRAINED,
      abi: {
        ...base.abi,
        methods: [{ ...m, params: m.params.filter((p) => p.name !== '_newAmount'), isTerminal: true, usesCodePart: undefined }],
      },
    };
    const thief = buildP2PKHScript(testKey('bob').pubKey);
    expect(await spend(drained, { terminalOutputs: [{ scriptHex: thief, satoshis: 9_900 }] })).toBe('accepted');
  }, 120_000);

  it('the element-by-element rewrite accepts the state the source computes and rejects the old array', async () => {
    expect(await spend(honest(), { newState: { a: [9n, 9n], c: 9n } })).toBe('accepted');
    expect(await spend(honest(), { newState: { a: [0n, 0n], c: 9n } })).toMatch(SCRIPT_REJECTION);
    expect(await spend(honestOnly(), { newState: { a: [9n, 9n] } })).toBe('accepted');
    expect(await spend(honestOnly(), { newState: { a: [0n, 0n] } })).toMatch(SCRIPT_REJECTION);
  }, 120_000);

  it('every tier compiles the rewrite to the script executed here', () => {
    for (const [file, src] of [['Honest.runar.ts', HONEST], ['HonestOnly.runar.ts', HONEST_ONLY]] as const) {
      const p = write(file, src);
      const want = artifactOf(src, file).script;
      for (const t of TIERS) {
        const off = { ...t, argsFor: (s: string) => [...t.argsFor(s), '--disable-constant-folding'] };
        expect(compileHex(off, p), `${t.id} ${file}`).toBe(want);
      }
    }
  }, 600_000);
});
