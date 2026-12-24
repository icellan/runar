import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { LockingScript, Spend, Transaction, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import {
  testKey,
  validateContractInput,
} from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { encodeScriptNumber, bytesToHex } from '../../packages/runar-testing/src/vm/utils.js';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0168 — a statement-form runtime FixedArray read whose index reads the
 * assignment target.
 *
 * `x = this.arr[i]` with a runtime `i` is expanded (pass 03b) into a fallback
 * assignment of the last slot followed by an if/else-if dispatch on the index:
 *
 *     x = arr__2; if (i === 0) x = arr__0; else if (i === 1) x = arr__1;
 *
 * A bare identifier or property index was treated as pure and left in place.
 * When the index IS the target (`x = this.arr[x]`, `this.st = this.next[this.st]`)
 * the fallback assignment overwrote it before the dispatch compared it, so the
 * dispatch tested the last slot's VALUE instead of the index. A shadowing
 * declaration in an inner block (`const x = this.arr[x]`) did the same: the
 * dispatch read the new inner `x`. With arr = [2, 0, 1] every such read
 * yielded arr[1] = 0. All seven tiers emitted the same wrong bytes.
 *
 * The fix (pass 03b, all seven tiers): when the index of a statement-form read
 * is an identifier or property that names the target, it is hoisted to a fresh
 * `const __idx_K` in front of the fallback assignment, exactly as an impure
 * index already was. No other read changes: the controls below (an impure
 * index, a nested read, an unrelated index, a ByteString array) are pinned to
 * HEAD's bytes and ANF.
 *
 * Oracle: `@bsv/sdk` Spend. Stateless shapes are spent directly (no preimage);
 * stateful shapes are deployed and called through `RunarContract` with a real
 * signer and the verdict for each candidate `want` is read from the SCRIPT by
 * rewriting the `want` push in the unlocking script (the sighash does not
 * cover it). The expected value comes from a hand-written source predicate
 * (`rd` below: an out-of-range index reads the last slot, the documented
 * by-design FIXEDARRAY-OOR behaviour).
 *
 * What this proves: per shape, fold ON and fold OFF, the TS reference's script
 * accepts exactly the source's value for every index in the grid and rejects
 * every other candidate; every other available tier emits the TS reference's
 * bytes and canonical ANF; the control shapes keep HEAD's bytes and ANF.
 *
 * What it does NOT prove: execution of the six other tiers' bytes beyond their
 * byte equality with the executed TS bytes; formats other than `.runar.ts`
 * (the defect and the fix are in pass 03b, after every parser has produced
 * the same AST); a ByteString-element array with the bug shape, which cannot
 * be written: the index must be a bigint, so it can only name a bigint target.
 */

const A = [2n, 0n, 1n];
/** Source semantics of a runtime read: out of range reads the last slot. */
const rd = (i: bigint): bigint => (i >= 0n && i < BigInt(A.length - 1) ? A[Number(i)]! : A[A.length - 1]!);
const L = [1n, 2n, 3n];
const rdLen = (i: bigint): bigint => (i >= 0n && i < BigInt(L.length - 1) ? L[Number(i)]! : L[L.length - 1]!);

const stateless = (name: string, body: string, members = '') =>
  `import { SmartContract, assert, len } from 'runar-lang';
import type { FixedArray, ByteString } from 'runar-lang';
class ${name} extends SmartContract {
  readonly arr: FixedArray<bigint, 3> = [2n, 0n, 1n];
  readonly bs: FixedArray<ByteString, 3> = ['aa', 'bbbb', 'cccccc'];
  constructor() { super(); }
${members}
  public m(x: bigint, c: bigint, want: bigint) {
${body}
  }
}
`;

interface StatelessShape {
  name: string;
  src: string;
  /** What the source computes, given the arguments x and c. */
  spec: (x: bigint, c: bigint) => bigint;
  /** A control: not the bug shape; its bytes and ANF are pinned to HEAD. */
  control?: boolean;
}

const STATELESS: StatelessShape[] = [
  {
    name: 'SelfIdx',
    src: stateless('SelfIdx', `    x = this.arr[x];
    assert(x === want);`),
    spec: (x) => rd(x),
  },
  {
    name: 'LetSelf',
    src: stateless('LetSelf', `    let y = x;
    y = this.arr[y];
    assert(y === want);`),
    spec: (x) => rd(x),
  },
  {
    // A declaration in an inner block shadowing the index it reads.
    name: 'Shadow',
    src: stateless('Shadow', `    if (c > 0n) { const x = this.arr[x]; assert(x === want); } else { assert(x === want); }`),
    spec: (x, c) => (c > 0n ? rd(x) : x),
  },
  {
    name: 'LoopSelf',
    src: stateless('LoopSelf', `    for (let i = 0n; i < 2n; i++) { x = this.arr[x]; }
    assert(x === want);`),
    spec: (x) => rd(rd(x)),
  },
  {
    name: 'BranchSelf',
    src: stateless('BranchSelf', `    if (c > 0n) { x = this.arr[x]; } else { x = x + 10n; }
    assert(x === want);`),
    spec: (x, c) => (c > 0n ? rd(x) : x + 10n),
  },
  {
    // In a pure private helper's reassigned parameter (stack-inlined).
    name: 'PureHelper',
    src: stateless('PureHelper', `    assert(this.h(x) + c === want);`, `  private h(x: bigint): bigint {
    x = this.arr[x];
    return x;
  }`),
    spec: (x, c) => rd(x) + c,
  },
  {
    // Several fresh names in one method: an impure hoist, a self-read, another
    // impure hoist, a second self-read; the 7-tier ANF equality checks the
    // shared `__idx_K` numbering.
    name: 'MultiIdx',
    src: stateless('MultiIdx', `    x = this.arr[c + 0n];
    x = this.arr[x];
    c = this.arr[x - 1n];
    c = this.arr[c];
    assert(x + c * 10n === want);`),
    spec: (_x, c) => {
      const x2 = rd(rd(c));
      return x2 + 10n * rd(rd(x2 - 1n));
    },
  },
  {
    // Control: a length-1 array has no dispatch, so a self-read was already
    // correct and keeps HEAD's bytes (no copy is made).
    name: 'CtlLen1',
    src: stateless('CtlLen1', `    x = this.one[x];
    assert(x === want);`, `  readonly one: FixedArray<bigint, 1> = [7n];`),
    spec: () => 7n,
    control: true,
  },
  {
    // Control: an impure index was already hoisted.
    name: 'CtlArith',
    src: stateless('CtlArith', `    x = this.arr[x + 1n];
    assert(x === want);`),
    spec: (x) => rd(x + 1n),
    control: true,
  },
  {
    // Control: the outer index is a read, hoisted as impure.
    name: 'CtlNested',
    src: stateless('CtlNested', `    x = this.arr[this.arr[x]];
    assert(x === want);`),
    spec: (x) => rd(rd(x)),
    control: true,
  },
  {
    // Control: the index does not name the target.
    name: 'CtlPlain',
    src: stateless('CtlPlain', `    const v = this.arr[x];
    c = this.arr[x];
    assert(v + c === want);`),
    spec: (x) => 2n * rd(x),
    control: true,
  },
  {
    // Control: a ByteString element array.
    name: 'CtlBytes',
    src: stateless('CtlBytes', `    let b = this.bs[x];
    b = this.bs[len(b) - 1n];
    assert(len(b) === want);`),
    spec: (x) => rdLen(rdLen(x) - 1n),
    control: true,
  },
];

const XS = [-1n, 0n, 1n, 2n, 3n];
const CS = [0n, 1n];
const WANTS = [-1n, 0n, 1n, 2n, 3n, 9n, 10n, 11n, 12n, 13n];

/** Minimal push of a script number (MINIMALDATA). */
function pushNum(v: bigint): string {
  const b = encodeScriptNumber(v);
  if (b.length === 0) return '00';
  if (b.length === 1 && b[0]! >= 1 && b[0]! <= 16) return (0x50 + b[0]!).toString(16);
  if (b.length === 1 && b[0] === 0x81) return '4f';
  return b.length.toString(16).padStart(2, '0') + bytesToHex(b);
}

interface Verdict {
  accepted: boolean;
  /** The Spend error for a rejected spend. */
  error?: string;
}

/**
 * A rejection only counts when it is the script's own check failing (an
 * OP_VERIFY or the final truthiness test), not a malformed spend.
 */
const SCRIPT_REJECTION = /truthy/;

function spendStateless(lockingHex: string, args: bigint[]): Verdict {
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
      unlockingScript: UnlockingScript.fromHex(args.map(pushNum).join('')),
    }).validate();
    return { accepted: ok };
  } catch (e) {
    return { accepted: false, error: e instanceof Error ? e.message : String(e) };
  }
}

// ---------------------------------------------------------------------------
// Stateful shapes, through RunarContract
// ---------------------------------------------------------------------------

const stateful = (name: string, members: string) =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray, ByteString } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  st: bigint;
  readonly next: FixedArray<bigint, 3> = [2n, 0n, 1n];
  constructor(st: bigint) { super(st); this.st = st; }
${members}
}
`;

interface StatefulShape {
  name: string;
  src: string;
  /** The unlocking arguments of `m` for a given want. */
  args: (want: bigint) => unknown[];
  /** What the source computes for `want`, given the deployed st. */
  spec: (st: bigint) => bigint;
}

const DATA = '6a0101';

/**
 * `want` is offset by 1000 so its push is a 2-byte data push that no other
 * argument of the call (preimage, output witness, change fields) can equal;
 * `rewriteWant` refuses unless exactly one chunk matches.
 */
const OFF_N = 1000n;

const STATEFUL: StatefulShape[] = [
  {
    name: 'PropSelf',
    src: stateful('PropSelf', `  public m(want: bigint) {
    this.st = this.next[this.st];
    assert(this.st + 1000n === want);
  }`),
    args: (w) => [w],
    spec: (st) => rd(st) + OFF_N,
  },
  {
    // The array is mutable state.
    name: 'PropMutArr',
    src: `import { StatefulSmartContract, assert } from 'runar-lang';
import type { FixedArray } from 'runar-lang';
class PropMutArr extends StatefulSmartContract {
  st: bigint;
  cells: FixedArray<bigint, 3> = [2n, 0n, 1n];
  constructor(st: bigint) { super(st); this.st = st; }
  public m(want: bigint) {
    this.st = this.cells[this.st];
    assert(this.st + 1000n === want);
  }
}
`,
    args: (w) => [w],
    spec: (st) => rd(st) + OFF_N,
  },
  {
    name: 'PropLoop',
    src: stateful('PropLoop', `  public m(want: bigint) {
    for (let i = 0n; i < 2n; i++) { this.st = this.next[this.st]; }
    assert(this.st + 1000n === want);
  }`),
    args: (w) => [w],
    spec: (st) => rd(rd(st)) + OFF_N,
  },
  {
    // An ANF-inlined helper (it emits an output) whose reassigned parameter is the target.
    name: 'HelperOut',
    src: stateful('HelperOut', `  private h(x: bigint, d: ByteString): bigint {
    this.addDataOutput(0n, d);
    x = this.next[x];
    return x;
  }
  public m(d: ByteString, want: bigint) {
    assert(this.h(this.st, d) + 1000n === want);
  }`),
    args: (w) => [DATA, w],
    spec: (st) => rd(st) + OFF_N,
  },
];

/**
 * Replace the one `want` push in `unlocking`; fail unless exactly one chunk
 * pushes it (a substring of the code-part push is not a match).
 */
function rewriteWant(unlocking: UnlockingScript, from: bigint, to: bigint): UnlockingScript {
  const fromHex = bytesToHex(encodeScriptNumber(from));
  const hits = unlocking.chunks
    .map((c, i) => (c.data !== undefined && bytesToHex(Uint8Array.from(c.data)) === fromHex ? i : -1))
    .filter((i) => i >= 0);
  if (hits.length !== 1) throw new Error(`want push ${fromHex} is pushed by ${hits.length} chunks`);
  const toBytes = Array.from(encodeScriptNumber(to));
  // Every value used here encodes to 2 bytes: a plain length-prefixed push.
  if (toBytes.length < 2 || toBytes.length > 75) throw new Error(`rewriteWant: ${to} is out of range`);
  const chunks = unlocking.chunks.map((c, i) => (i === hits[0] ? { op: toBytes.length, data: toBytes } : c));
  return new UnlockingScript(chunks);
}

/**
 * Deploy `src` (TS reference) with `st`, build the call with whichever of
 * `wants` the SDK will build, then return the SCRIPT's verdict for each.
 */
async function verdicts(s: StatefulShape, st: bigint, wants: bigint[], disableConstantFolding: boolean): Promise<Verdict[]> {
  const compiled = compile(s.src, { fileName: `${s.name}.runar.ts`, disableConstantFolding });
  if (!compiled.artifact) {
    throw new Error(`compile failed: ${(compiled.diagnostics || []).map((d) => d.message).join('; ')}`);
  }
  const key = testKey('alice');
  const signer = new LocalSigner(key.privKey);
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: key.privKey.slice(0, 64),
    outputIndex: 0,
    satoshis: 500_000,
    script: buildP2PKHScript(key.pubKey),
  });
  const contract = new RunarContract(compiled.artifact, [st]);
  await contract.deploy(provider, signer, {});
  const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);

  let built: bigint | undefined;
  const errors: string[] = [];
  for (const w of wants) {
    try {
      await contract.call('m', s.args(w), provider, signer, {});
      built = w;
      break;
    } catch (e) {
      errors.push(`want=${w}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  if (built === undefined) throw new Error(`no call could be built:\n${errors.join('\n')}`);
  const callHex = provider.getBroadcastedTxs()[1]!;

  return wants.map((w) => {
    const tx = Transaction.fromHex(callHex);
    tx.inputs[0]!.unlockingScript = rewriteWant(tx.inputs[0]!.unlockingScript!, built!, w);
    try {
      return { accepted: validateContractInput(tx, 0, deployTx, 0) };
    } catch (e) {
      // A thrown validation error is a failed spend; the caller checks why.
      return { accepted: false, error: e instanceof Error ? e.message : String(e) };
    }
  });
}

// ---------------------------------------------------------------------------
// Cross-tier bytes and ANF
// ---------------------------------------------------------------------------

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

/**
 * HEAD (b73de46f7, before this fix) for the control shapes: every tier's
 * script hex (sha256 of the hex text) and the canonical ANF, fold ON / OFF.
 */
const HEAD_PINS: Record<string, { hex: { on: string; off: string }; anf: { on: string; off: string } }> = {
  CtlLen1: { hex: { on: '3d305e63bb7ce641', off: '3d305e63bb7ce641' }, anf: { on: 'b12a1ea4c93a7212', off: 'b12a1ea4c93a7212' } },
  CtlArith: { hex: { on: '6b55b9b392efd8e6', off: '6b55b9b392efd8e6' }, anf: { on: 'e4ece09556447567', off: 'e4ece09556447567' } },
  CtlNested: { hex: { on: '7ef0382671b8001b', off: '7ef0382671b8001b' }, anf: { on: '77afb1a6b3c7d51f', off: '77afb1a6b3c7d51f' } },
  CtlPlain: { hex: { on: '3902350d94d9dd7c', off: '3902350d94d9dd7c' }, anf: { on: '25810118d66e8fe3', off: '25810118d66e8fe3' } },
  CtlBytes: { hex: { on: 'ac742a6970e501da', off: 'ac742a6970e501da' }, anf: { on: '6b0f8b02d627eb17', off: '6b0f8b02d627eb17' } },
};

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0168-idx-target-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function crossTier(name: string, src: string): void {
  const p = join(dir, `${name}.runar.ts`);
  writeFileSync(p, src);
  for (const off of [false, true]) {
    const ref = compileHex(off ? foldOff(TS_TIER!) : TS_TIER!, p);
    const refAnf = tsAnf(src, `${name}.runar.ts`, off);
    for (const t of TIERS) {
      if (t.id === 'ts') continue;
      expect(compileHex(off ? foldOff(t) : t, p), `${t.id} hex fold ${off ? 'off' : 'on'}`).toBe(ref);
      expect(nativeAnf(t, p, off), `${t.id} anf fold ${off ? 'off' : 'on'}`).toBe(refAnf);
    }
  }
}

describe('F-0168: a statement-form FixedArray read whose index names the target — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const s of STATELESS) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (fold ${fold}): the script accepts exactly the source's value for every index`, () => {
        const c = compile(s.src, { fileName: `${s.name}.runar.ts`, disableConstantFolding: fold === 'off' });
        expect(c.artifact, c.diagnostics.map((d) => d.message).join('; ')).toBeDefined();
        const bad: string[] = [];
        for (const x of XS) {
          for (const cc of CS) {
            const right = s.spec(x, cc);
            for (const w of WANTS) {
              const v = spendStateless(c.artifact!.script, [x, cc, w]);
              if (v.accepted !== (w === right)) bad.push(`x=${x} c=${cc} want=${w} (source: ${right})`);
              if (!v.accepted && !SCRIPT_REJECTION.test(v.error ?? '')) {
                bad.push(`x=${x} c=${cc} want=${w} rejected for another reason: ${v.error}`);
              }
            }
            // The source's own value, whether or not it is among WANTS.
            if (!spendStateless(c.artifact!.script, [x, cc, right]).accepted) bad.push(`x=${x} c=${cc} right=${right} rejected`);
          }
        }
        expect(bad).toEqual([]);
      }, 120_000);
    }

    it(`${s.name}: every tier emits the TS reference's bytes and ANF, fold ON and OFF`, () => {
      crossTier(s.name, s.src);
    }, 600_000);
  }

  for (const s of STATEFUL) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (fold ${fold}): the script accepts exactly the source's next state`, async () => {
        for (const st of [0n, 1n, 2n]) {
          const right = s.spec(st);
          const wrong = [-1n, 0n, 1n, 2n, 3n].map((w) => w + OFF_N).filter((w) => w !== right);
          const wants = [right, ...wrong];
          const got = await verdicts(s, st, wants, fold === 'off');
          expect({ st, accepts: wants.filter((_, i) => got[i]!.accepted) }).toEqual({ st, accepts: [right] });
          for (const [i, v] of got.entries()) {
            if (!v.accepted) expect(v.error ?? '', `st=${st} want=${wants[i]}`).toMatch(SCRIPT_REJECTION);
          }
        }
      }, 300_000);
    }

    it(`${s.name}: every tier emits the TS reference's bytes and ANF, fold ON and OFF`, () => {
      crossTier(s.name, s.src);
    }, 600_000);
  }

  for (const [name, pin] of Object.entries(HEAD_PINS)) {
    it(`${name} (control): every tier emits HEAD's ANF and bytes, fold ON and OFF`, () => {
      const s = STATELESS.find((x) => x.name === name)!;
      const p = join(dir, `${name}-pin.runar.ts`);
      writeFileSync(p, s.src);
      for (const fold of ['on', 'off'] as const) {
        const off = fold === 'off';
        expect(sha16(tsAnf(s.src, `${name}.runar.ts`, off)), `ts anf fold ${fold}`).toBe(pin.anf[fold]);
        for (const t of TIERS) {
          expect(sha16(compileHex(off ? foldOff(t) : t, p)), `${t.id} hex fold ${fold}`).toBe(pin.hex[fold]);
          if (t.id !== 'ts') expect(sha16(nativeAnf(t, p, off)), `${t.id} anf fold ${fold}`).toBe(pin.anf[fold]);
        }
      }
    }, 600_000);
  }

  it('every control shape is pinned', () => {
    expect(Object.keys(HEAD_PINS).sort()).toEqual(STATELESS.filter((s) => s.control).map((s) => s.name).sort());
  });
});
