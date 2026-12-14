import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { LockingScript, Spend, UnlockingScript } from '@bsv/sdk';
import { compile, parse, typecheck, lowerToANF } from 'runar-compiler';
import { encodeScriptNumber, bytesToHex } from '../../packages/runar-testing/src/vm/utils.js';
import { Tier, buildSourceTiers, buildIrTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0172 — a `++` / `--` of a local inside a ternary arm (or the right operand
 * of `&&` / `||`) is not merged back into the enclosing scope.
 *
 * Pass 04 lowers each ternary arm into its own sub-scope (the right operand of
 * `&&` / `||` desugars to a ternary arm) and, unlike `lowerIfStatement`, emits
 * no merge for a local the arm rebinds. Before F-0170 the reviewer's
 * `let y = c ? x++ : 0n; assert(x == k)` compiled in every tier to a script
 * that read the OLD `x` after the ternary: it accepted a spend the source
 * rejects (a=5, c=true, k=5) and rejected the honest one (k=6). At F-0170's
 * HEAD (e08df8f00) the same shapes outside a loop die in stack lowering with an
 * INTERNAL codegen error ("conditional needs 1 placeholder push(es)", "branch
 * result depth mismatch", "conditional arms leave different stack layouts"),
 * while inside a loop body they compile (and, for every input tried, to the
 * source's value). Neither is a supported lowering: there is no merge.
 *
 * The fix is a REFUSAL in the validator of every tier, with one shared
 * diagnostic (`MSG` below): a `++` / `--` whose operand is a local or a
 * parameter (a bare identifier, or the root of an index chain) anywhere under a
 * ternary's consequent / alternate or under the right operand of `&&` / `||`.
 * A write in the ternary's CONDITION or the LEFT operand of `&&` / `||` is
 * evaluated unconditionally and stays accepted, as do reads, pure arms and a
 * private helper that `++`es its own parameter (the helper's scope, not the
 * caller's). No lowering file changes, so every accepted source keeps its
 * bytes; the `--ir` path does not run the source validator and is unchanged.
 *
 * What this proves: every `REFUSED` shape is refused by every available tier,
 * fold ON and OFF, with the shared text naming each written local (TwoVars
 * names both); the `.runar.java` spelling is refused the same way in every
 * tier, and every tier that parses the `.runar.sol` spelling refuses it with
 * the same text; each `CONTROL` keeps HEAD's TS script and ANF (sha pins), is
 * byte- and ANF-identical across every tier, fold ON and OFF, and its TS script
 * executed on @bsv/sdk Spend accepts exactly the value an independent
 * JavaScript transcription of the body computes; the `--ir` lane still
 * compiles the frontend's own ANF of a loop-body arm write (lowered without
 * the validator) to the same bytes in every IR tier, and that script accepts
 * exactly the source's value.
 *
 * What it does NOT prove: property writes in an arm (`c ? this.n++ : 0n`, a
 * helper that writes a property) — a different target, still failing closed
 * with the internal stack-lowering error, not covered by this rule; execution
 * of the other tiers' control bytes beyond byte equality with the executed TS
 * bytes; the Zig tier locally (the host toolchain cannot build it, so a stale
 * Zig binary will fail the refusal cases here; CI builds it).
 */

const MSG = (name: string) =>
  `Local variable '${name}' cannot be changed by ++/-- inside a conditional (ternary) expression arm ` +
  `or the right operand of && / ||: a write there is not merged back into the enclosing scope, ` +
  `so the code after the expression would not see it. Use an if/else statement instead`;

const stateless = (name: string, body: string, members = '') =>
  `import { SmartContract, assert } from 'runar-lang';
class ${name} extends SmartContract {
  constructor() { super(); }
${members}
  public m(a: bigint, c: boolean, want: bigint) {
${body}
  }
}
`;

const LOOP = 'for (let i = 0n; i < 3n; i++) {';

interface Refused {
  name: string;
  src: string;
  /** The locals the diagnostic must name (default ['x']). */
  names?: string[];
}

const REFUSED: Refused[] = [
  {
    // The reviewer's probe (TArm2.runar.ts), verbatim apart from the class name.
    name: 'ReviewerTArm2',
    src: `import { SmartContract, assert } from 'runar-lang';
class ReviewerTArm2 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public m(a: bigint, c: boolean) {
    let x = a;
    let y = c ? x++ : 0n;
    assert(x === this.k);
  }
}
`,
  },
  { name: 'PostThen', src: stateless('PostThen', `    let x = a;
    const y = c ? x++ : 0n;
    assert(x * 100n + y === want);`) },
  { name: 'PreThen', src: stateless('PreThen', `    let x = a;
    const y = c ? ++x : 0n;
    assert(x * 100n + y === want);`) },
  { name: 'PostElseDec', src: stateless('PostElseDec', `    let x = a;
    const y = c ? 0n : x--;
    assert(x * 100n + y === want);`) },
  { name: 'PreElseDec', src: stateless('PreElseDec', `    let x = a;
    const y = c ? 0n : --x;
    assert(x * 100n + y === want);`) },
  { name: 'BothArms', src: stateless('BothArms', `    let x = a;
    const y = c ? x++ : x--;
    assert(x * 100n + y === want);`) },
  { name: 'TwoVars', names: ['x', 'z'], src: stateless('TwoVars', `    let x = a;
    let z = a;
    const y = c ? x++ : z++;
    assert(x * 100n + z * 10n + y === want);`) },
  { name: 'AndRight', src: stateless('AndRight', `    let x = a;
    const b = c && (x++ >= 0n);
    assert(b);
    assert(x === want);`) },
  { name: 'OrRight', src: stateless('OrRight', `    let x = a;
    const b = c || (x++ >= 0n);
    assert(b);
    assert(x === want);`) },
  { name: 'AndRightInIfCond', src: stateless('AndRightInIfCond', `    let x = a;
    let r = 0n;
    if (c && (++x > 0n)) { r = 1n; }
    assert(x * 10n + r === want);`) },
  { name: 'Nested', src: stateless('Nested', `    let x = a;
    const y = c ? (c ? x++ : 1n) : 2n;
    assert(x * 100n + y === want);`) },
  { name: 'NestedInInnerCondition', src: stateless('NestedInInnerCondition', `    let x = a;
    const y = c ? ((x++ > 0n) ? 1n : 2n) : 3n;
    assert(x * 100n + y === want);`) },
  { name: 'InCallArg', src: stateless('InCallArg', `    let x = a;
    assert((c ? x++ : x) >= 0n);
    assert(x === want);`) },
  { name: 'InHelperArg', src: stateless('InHelperArg', `    let x = a;
    const y = c ? this.h(x++) : 0n;
    assert(x * 100n + y === want);`, '  private h(v: bigint): bigint { return v + 1n; }') },
  { name: 'ExpressionStatement', src: stateless('ExpressionStatement', `    let x = a;
    c ? x++ : 0n;
    assert(x === want);`) },
  { name: 'Param', names: ['a'], src: stateless('Param', `    const y = c ? a++ : 0n;
    assert(a * 100n + y === want);`) },
  {
    // Compiled at HEAD, to the source's value for every input tried; refused now.
    name: 'LoopBody',
    src: stateless('LoopBody', `    let x = a;
    let s = 0n;
    ${LOOP} s = s + (c ? x++ : 0n); }
    assert(x * 100n + s === want);`),
  },
  { name: 'LoopBodyAndRight', src: stateless('LoopBodyAndRight', `    let x = a;
    let s = 0n;
    ${LOOP} if (c && (x++ > 0n)) { s = s + 1n; } }
    assert(x * 100n + s === want);`) },
  { name: 'LoopBodyParam', names: ['a'], src: stateless('LoopBodyParam', `    let s = 0n;
    ${LOOP} s = s + (c ? a-- : 0n); }
    assert(a * 100n + s === want);`) },
  // Statement positions other than a declaration initializer.
  { name: 'PlainAssignRhs', src: stateless('PlainAssignRhs', `    let x = a;
    let y = 0n;
    y = c ? x++ : 0n;
    assert(x * 100n + y === want);`) },
  { name: 'CompoundAssignRhs', src: stateless('CompoundAssignRhs', `    let x = a;
    let y = 1n;
    y += c ? x++ : 0n;
    assert(x * 100n + y === want);`) },
  { name: 'LoopBodyCompoundAssign', src: stateless('LoopBodyCompoundAssign', `    let x = a;
    let s = 0n;
    ${LOOP} s += c ? x++ : 0n; }
    assert(x * 100n + s === want);`) },
  { name: 'HelperReturn', names: ['v'], src: stateless('HelperReturn', `    assert(this.h(a, c) === want);`,
    '  private h(v: bigint, c: boolean): bigint { return c ? v++ : 0n; }') },
  {
    name: 'ArrayReadIndex',
    names: ['i'],
    src: `import { SmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class ArrayReadIndex extends SmartContract {
  readonly arr: FixedArray<bigint, 3> = [2n, 0n, 1n];
  constructor() { super(); }
  public m(a: bigint, c: boolean, want: bigint) {
    let i = a;
    const v = this.arr[c ? i++ : 0n];
    assert(v * 100n + i === want);
  }
}
`,
  },
  {
    name: 'ArrayWriteIndex',
    names: ['i'],
    src: `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class ArrayWriteIndex extends StatefulSmartContract {
  cells: FixedArray<bigint, 3> = [2n, 0n, 1n];
  constructor() { super(); }
  public m(a: bigint, c: boolean) {
    let i = a;
    this.cells[c ? i++ : 0n] = 9n;
    assert(i >= 0n);
  }
}
`,
  },
  {
    // A nested FixedArray write target: the arm write sits in the INNER index.
    name: 'NestedArrayWriteIndex',
    names: ['i'],
    src: `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class NestedArrayWriteIndex extends StatefulSmartContract {
  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];
  constructor() { super(); }
  public m(a: bigint, c: boolean) {
    let i = a;
    this.grid[c ? i++ : 0n][1n] = 9n;
    assert(i >= 0n);
  }
}
`,
  },
  {
    // A write in a super(...) argument (the Zig AST keeps these outside the body).
    name: 'SuperArm',
    names: ['k'],
    src: `import { SmartContract, assert } from 'runar-lang';
class SuperArm extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) {
    super(k > 0n ? k++ : 0n);
    this.k = k;
  }
  public m(a: bigint) {
    assert(a === this.k);
  }
}
`,
  },
  {
    name: 'StatefulLocal',
    src: `import { StatefulSmartContract, assert } from 'runar-lang';
class StatefulLocal extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public m(c: boolean) {
    let x = this.count;
    const y = c ? x++ : 0n;
    this.count = x + y;
    assert(y >= 0n);
  }
}
`,
  },
  {
    name: 'Constructor',
    src: `import { SmartContract, assert } from 'runar-lang';
class Constructor extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) {
    super(k);
    let x = k;
    const y = k > 0n ? x++ : 0n;
    this.k = k;
  }
  public m(a: bigint) {
    assert(a === this.k);
  }
}
`,
  },
];

interface Control {
  name: string;
  src: string;
  /** The body, transcribed into JavaScript (real ++ semantics). */
  spec: (a: bigint, c: boolean) => bigint;
}

/* eslint-disable prefer-const */
const CONTROLS: Control[] = [
  {
    // A write in the ternary's CONDITION is unconditional.
    name: 'CtlCondition',
    src: stateless('CtlCondition', `    let x = a;
    const y = (x++ > 0n) ? 1n : 2n;
    assert(x * 100n + y === want);`),
    spec: (a) => { let x = a; const y = (x++ > 0n) ? 1n : 2n; return x * 100n + y; },
  },
  {
    // The LEFT operand of && is unconditional.
    name: 'CtlAndLeft',
    src: stateless('CtlAndLeft', `    let x = a;
    let r = 0n;
    if ((x++ > 0n) && c) { r = 1n; }
    assert(x * 10n + r === want);`),
    spec: (a, c) => { let x = a; let r = 0n; if ((x++ > 0n) && c) { r = 1n; } return x * 10n + r; },
  },
  {
    // Reads and pure arms.
    name: 'CtlPureArms',
    src: stateless('CtlPureArms', `    let x = a;
    const y = c ? x + 1n : x - 1n;
    const b = c && (x > 0n);
    assert(y * 10n + (b ? 1n : 0n) === want);`),
    spec: (a, c) => { const x = a; const y = c ? x + 1n : x - 1n; const b = c && (x > 0n); return y * 10n + (b ? 1n : 0n); },
  },
  {
    // A helper that ++es its OWN parameter, called in an arm: the write is in
    // the helper's scope, not the caller's.
    name: 'CtlHelperOwnParam',
    src: stateless('CtlHelperOwnParam', `    let x = a;
    const y = c ? this.h(x) : 0n;
    assert(x * 100n + y === want);`, '  private h(v: bigint): bigint { v++; return v; }'),
    spec: (a, c) => { const x = a; const h = (v: bigint) => { v++; return v; }; const y = c ? h(x) : 0n; return x * 100n + y; },
  },
  {
    // The if/else statement the diagnostic points to.
    name: 'CtlIfStatement',
    src: stateless('CtlIfStatement', `    let x = a;
    let y = 0n;
    if (c) { y = x++; }
    assert(x * 100n + y === want);`),
    spec: (a, c) => { let x = a; let y = 0n; if (c) { y = x++; } return x * 100n + y; },
  },
];
/* eslint-enable prefer-const */

/**
 * HEAD (e08df8f00, before this change): the TS reference's script hex and
 * canonical ANF, sha256 of the text, first 16 hex digits, fold ON / OFF.
 */
const HEAD_PINS: Record<string, { hex: { on: string; off: string }; anf: { on: string; off: string } }> = {
  CtlCondition: { hex: { on: '5783b023bc928ba2', off: '5783b023bc928ba2' }, anf: { on: 'df1992c48e793b39', off: 'df1992c48e793b39' } },
  CtlAndLeft: { hex: { on: 'a3c2fbb6f74b7127', off: 'a3c2fbb6f74b7127' }, anf: { on: '6eaaa372ba542cff', off: '6eaaa372ba542cff' } },
  CtlPureArms: { hex: { on: '5c759391be114826', off: '5c759391be114826' }, anf: { on: '2a3ee48ebed957e3', off: '2a3ee48ebed957e3' } },
  CtlHelperOwnParam: { hex: { on: '62e2ba3442025762', off: '62e2ba3442025762' }, anf: { on: '130053ec0fb7b05d', off: '130053ec0fb7b05d' } },
  CtlIfStatement: { hex: { on: 'df6c039c0bc0f1bd', off: 'df6c039c0bc0f1bd' }, anf: { on: '8648aca08a7cacb0', off: '8648aca08a7cacb0' } },
};

const AS = [-2n, -1n, 0n, 1n, 3n];
const CS = [false, true];

/** Minimal push of a script number (MINIMALDATA). */
function pushNum(v: bigint): string {
  const b = encodeScriptNumber(v);
  if (b.length === 0) return '00';
  if (b.length === 1 && b[0]! >= 1 && b[0]! <= 16) return (0x50 + b[0]!).toString(16);
  if (b.length === 1 && b[0] === 0x81) return '4f';
  return b.length.toString(16).padStart(2, '0') + bytesToHex(b);
}

/** A rejection only counts when it is the script's own check failing. */
const SCRIPT_REJECTION = /truthy/;

function spend(lockingHex: string, a: bigint, c: boolean, want: bigint): { accepted: boolean; error?: string } {
  try {
    const ok = new Spend({
      sourceTXID: '11'.repeat(32),
      sourceOutputIndex: 0,
      sourceSatoshis: 1000,
      transactionVersion: 2,
      otherInputs: [],
      inputIndex: 0,
      inputSequence: 0xffffffff,
      lockTime: 0,
      outputs: [],
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(pushNum(a) + pushNum(c ? 1n : 0n) + pushNum(want)),
    }).validate();
    return { accepted: ok };
  } catch (e) {
    return { accepted: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/** Every `want` near the source's value; exactly the source's value must be accepted. */
function checkExecution(script: string, spec: (a: bigint, c: boolean) => bigint): string[] {
  const bad: string[] = [];
  for (const a of AS) {
    for (const c of CS) {
      const right = spec(a, c);
      for (const d of [0n, 1n, -1n, 2n, -2n, 10n, -10n, 100n, -100n, 101n, -101n, 99n]) {
        const w = right + d;
        const v = spend(script, a, c, w);
        if (v.accepted !== (d === 0n)) bad.push(`a=${a} c=${c} want=${w} accepted=${v.accepted} (source: ${right})`);
        if (!v.accepted && d !== 0n && !SCRIPT_REJECTION.test(v.error ?? '')) {
          bad.push(`a=${a} c=${c} want=${w} rejected for another reason: ${v.error}`);
        }
      }
    }
  }
  return bad;
}

/** Canonical ANF text: sorted keys, no `sourceLoc`, bigints as numbers. */
function canonicalAnf(anf: unknown): string {
  const norm = (v: unknown): unknown => {
    if (typeof v === 'bigint') return Number(v);
    if (Array.isArray(v)) return v.map(norm);
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(
        Object.keys(v as object)
          .filter((k) => k !== 'sourceLoc')
          .sort()
          .map((k) => [k, norm((v as Record<string, unknown>)[k])]),
      );
    }
    return v;
  };
  return JSON.stringify(norm(anf));
}

function tsAnf(src: string, fileName: string, disableConstantFolding: boolean): string {
  const r = compile(src, { fileName, disableConstantFolding });
  if (!r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return canonicalAnf(r.anf);
}

function nativeAnf(tier: Tier, path: string, disableConstantFolding: boolean): string {
  const fold = disableConstantFolding ? ['--disable-constant-folding'] : [];
  const argv = [...tier.prefix, ...(tier.id === 'zig' ? ['compile', path] : ['--source', path]), '--emit-ir', ...fold];
  const res = spawnSync(tier.cmd!, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  if (res.error || res.status !== 0) {
    throw new Error(`${tier.id} --emit-ir exited ${res.status}: ${`${res.stderr ?? ''}${res.stdout ?? ''}`.slice(0, 400)}`);
  }
  return canonicalAnf(JSON.parse(res.stdout));
}

const sha16 = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 16);

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');
const IR_TIERS = buildIrTiers().filter((t) => t.cmd !== null);

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0172-arm-write-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** Every tier's verdict on `path`, fold ON and OFF: 'refused' iff it refuses with MSG for every name. */
function refusals(path: string, names: string[], tiers: Tier[]): Record<string, string> {
  const got: Record<string, string> = {};
  for (const off of [false, true]) {
    for (const t of tiers) {
      const { verdict, diag } = judge(off ? foldOff(t) : t, path);
      got[`${t.id} fold ${off ? 'off' : 'on'}`] =
        verdict === 'rejected'
          ? names.every((n) => diag.includes(MSG(n)))
            ? 'refused'
            : `refused with another diagnostic: ${diag.slice(0, 300)}`
          : 'ACCEPTED';
    }
  }
  return got;
}

const allRefused = (got: Record<string, string>) => Object.fromEntries(Object.keys(got).map((k) => [k, 'refused']));

describe('F-0172: ++/-- of a local in a ternary arm or the right operand of && / || is refused by every tier', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const r of REFUSED) {
    it(`${r.name}: every tier refuses it with the shared diagnostic (fold ON and OFF)`, () => {
      const names = r.names ?? ['x'];
      const c = compile(r.src, { fileName: `${r.name}.runar.ts` });
      expect(c.artifact, 'the TS reference compiled it').toBeUndefined();
      for (const n of names) expect(c.diagnostics.map((d) => d.message).join('\n')).toContain(MSG(n));
      const p = join(dir, `${r.name}.runar.ts`);
      writeFileSync(p, r.src);
      const got = refusals(p, names, TIERS);
      expect(got).toEqual(allRefused(got));
    }, 600_000);
  }

  it('prefix `++x` in an arm: every tier that reports a position anchors it at the written local, line 7 column 20', () => {
    // `    const y = c ? ++x : 0n;` is line 7 of PreThen; `x` is column 20, the
    // operator column 18. The diagnostic names the local, and the local's own
    // token is the one position every tier's AST records (N-463); none of the
    // native ASTs records the ++/-- operator. Zig's expressions carry no
    // identifier position, so it anchors at the enclosing statement, as its
    // N-049 rule does; it is checked for the text only.
    const r = REFUSED.find((x) => x.name === 'PreThen')!;
    expect(r.src.split('\n')[6]).toBe('    const y = c ? ++x : 0n;');
    const p = join(dir, 'PreThen-loc.runar.ts');
    writeFileSync(p, r.src);
    const got: Record<string, string> = {};
    for (const t of TIERS) {
      const { verdict, diag } = judge(t, p);
      const line = diag.split('\n').find((l) => l.includes(MSG('x'))) ?? '';
      got[t.id] =
        verdict !== 'rejected' || line === ''
          ? `no shared diagnostic: ${diag.slice(0, 300)}`
          : t.id === 'zig' || /PreThen-loc\.runar\.ts:7:20: /.test(line)
            ? 'anchored'
            : `anchored elsewhere: ${line.slice(0, 200)}`;
    }
    expect(got).toEqual(Object.fromEntries(Object.keys(got).map((k) => [k, 'anchored'])));
  }, 600_000);

  it('.runar.java: every tier refuses `c ? x++ : a` with the shared diagnostic', () => {
    const sub = mkdtempSync(join(dir, 'java-'));
    const p = join(sub, 'ArmJ.runar.java');
    writeFileSync(p, `package p;
import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.types.Bigint;
import static runar.lang.Builtins.assertThat;
class ArmJ extends SmartContract {
    ArmJ() { super(); }
    @Public
    void m(Bigint a, boolean c, Bigint want) {
        Bigint x = a;
        Bigint y = c ? x++ : a;
        assertThat(x.eq(want));
    }
}
`);
    const got = refusals(p, ['x'], TIERS);
    expect(got).toEqual(allRefused(got));
  }, 600_000);

  it('.runar.sol: every tier refuses `c ? ++x : a` with the shared diagnostic', () => {
    const sub = mkdtempSync(join(dir, 'sol-'));
    const p = join(sub, 'ArmS.runar.sol');
    writeFileSync(p, `pragma runar ^0.1.0;
contract ArmS is SmartContract {
    constructor() {}
    function m(bigint a, bool c, bigint want) public {
        bigint x = a;
        bigint y = c ? ++x : a;
        require(x == want);
    }
}
`);
    // Prefix `++x`: every tier's Solidity-like parser accepts it in that
    // position (TS's has no POSTFIX there), so every tier must reach the rule.
    const got = refusals(p, ['x'], TIERS);
    expect(got).toEqual(allRefused(got));
  }, 600_000);

  for (const s of CONTROLS) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (control, fold ${fold}): the TS script accepts exactly the JavaScript evaluator's value`, () => {
        const c = compile(s.src, { fileName: `${s.name}.runar.ts`, disableConstantFolding: fold === 'off' });
        expect(c.artifact, c.diagnostics.map((d) => d.message).join('; ')).toBeDefined();
        expect(checkExecution(c.artifact!.script, s.spec)).toEqual([]);
      }, 120_000);
    }

    it(`${s.name} (control): HEAD's TS hex and ANF, and every tier emits the same bytes and ANF, fold ON and OFF`, () => {
      const p = join(dir, `${s.name}.runar.ts`);
      writeFileSync(p, s.src);
      for (const fold of ['on', 'off'] as const) {
        const off = fold === 'off';
        const refAnf = tsAnf(s.src, `${s.name}.runar.ts`, off);
        const refHex = compileHex(off ? foldOff(TS_TIER!) : TS_TIER!, p);
        expect(sha16(refAnf), `ts anf fold ${fold}`).toBe(HEAD_PINS[s.name]!.anf[fold]);
        expect(sha16(refHex), `ts hex fold ${fold}`).toBe(HEAD_PINS[s.name]!.hex[fold]);
        for (const t of TIERS) {
          if (t.id === 'ts') continue;
          expect(compileHex(off ? foldOff(t) : t, p), `${t.id} hex fold ${fold}`).toBe(refHex);
          expect(nativeAnf(t, p, off), `${t.id} anf fold ${fold}`).toBe(refAnf);
        }
      }
    }, 600_000);
  }

  it('every control is pinned', () => {
    expect(Object.keys(HEAD_PINS).sort()).toEqual(CONTROLS.map((s) => s.name).sort());
  });

  it('--ir lane: the frontend ANF of a loop-body arm write (lowered without the validator) still compiles in every IR tier, to bytes that accept exactly the source value', () => {
    const src = REFUSED.find((r) => r.name === 'LoopBody')!.src;
    const parsed = parse(src, 'LoopBody.runar.ts');
    expect(parsed.contract, JSON.stringify(parsed.errors)).toBeTruthy();
    expect(typecheck(parsed.contract!).errors).toEqual([]);
    const anf = lowerToANF(parsed.contract!);
    const p = join(dir, 'LoopBody.anf.json');
    writeFileSync(p, JSON.stringify(anf, (k, v: unknown) => (k === 'sourceLoc' ? undefined : typeof v === 'bigint' ? Number(v) : v)));
    expect(IR_TIERS.length).toBeGreaterThanOrEqual(2);
    const hexes = new Set(IR_TIERS.map((t) => compileHex(t, p)));
    expect(hexes.size, [...hexes].join('\n')).toBe(1);
    // let x = a; let s = 0; three laps of s += c ? x++ : 0; want = x * 100 + s.
    const spec = (a: bigint, c: boolean) => {
      let x = a;
      let s = 0n;
      for (let i = 0; i < 3; i++) s = s + (c ? x++ : 0n);
      return x * 100n + s;
    };
    expect(checkExecution([...hexes][0]!, spec)).toEqual([]);
  }, 600_000);
});
