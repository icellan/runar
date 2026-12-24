import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { Transaction } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import {
  testKey,
  validateContractInput,
} from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0177 (CL-BUG-085) — a call inside the operand of `++` / `--` was invisible
 * to the effect and field scans, so a private helper called in a `++` index
 * (`this.arr[this.h()]++`) hid its outputs and its preimage-field reads.
 *
 * The defect. Every analysis that decides a method's continuation walks the
 * method's expressions, and the increment/decrement arm of each walker either
 * stopped after its own state-write check (the side-effect summary in every
 * tier) or did not exist at all (the D25 class's call scan, the @sighash field
 * scan and the R-127 loop-output search in several tiers). A call reachable
 * only through the operand was therefore never seen. Measured at HEAD
 * 7a9f87232, the four audit probes (rebuilt below from the audit's files):
 *
 *   DataHid   `this.arr[this.emitData()]++`, emitData() does addDataOutput.
 *             ts/python/ruby: D25 'single' -> @sighash SINGLE|FORKID, while
 *             the continuation hashes the state output AND the data output.
 *             SINGLE commits to one output only, so no transaction satisfies
 *             it: executed on @bsv/sdk Spend, the SDK-built honest call is
 *             REJECTED. go refused late (IR backstop), rust/java/zig refused
 *             with the SINGLE multi-output error — a sound contract refused.
 *   SeqHid    same shape, the helper reads extractHashSequence (a
 *             SINGLE-incompatible read): ts/python/ruby compiled it under
 *             SINGLE, where hashSequence is zeroed; go/rust/java/zig refused.
 *   IncA      `this.c[extractSigHashType(this.txPreimage) - 65n]++`: all
 *             tiers compiled it under SINGLE; go/python/ruby/java/zig ALSO
 *             added the D25 bind field (their post-expansion re-run saw the
 *             call), ts did not — one script, two different artifacts.
 *   IncOutHid the helper does addOutput: compiled everywhere but go, under
 *             SINGLE, although the `const k = ...` spelling is refused by D27.
 *   PayHid    the helper does requireOutputP2PKH, the method addOutput:
 *             compiled everywhere, although the `const k = ...` spelling is
 *             refused by the requireOutputP2PKH output-layout guard.
 *
 * The fix: every such walker recurses into the `++`/`--` operand like every
 * other arm, so each `this.arr[CALL]++` shape now behaves exactly as its
 * `const k = CALL; this.arr[k]++;` control (and as `this.arr[CALL] = v`,
 * whose assignment TARGET every walker already visited).
 *
 * What this proves, per available tier, fold ON and fold OFF:
 *   - each hidden-call shape compiles to the SAME script hex as its control
 *     and to the same ABI (method params + sigHashType) and stateFields;
 *   - IncOutHid and PayHid (and their `--` / prefix twins) are refused with
 *     the same shared sentence their controls are refused with;
 *   - a helper with addDataOutput called in a `++` index inside a loop is
 *     refused with the shared R-127 loop-output sentence;
 *   - executed (TS reference, @bsv/sdk Spend through RunarContract): the
 *     SDK-built honest bump() of DataHid is ACCEPTED.
 *
 * What it does NOT prove:
 *   - execution of the other six tiers' bytes beyond their byte equality with
 *     the executed TS bytes (and with their own control);
 *   - surfaces other than .runar.ts: the operand walk is surface-independent
 *     (every parser lowers `++` to the one increment node), not repeated here;
 *   - that accepted tracked programs keep their bytes (measured by a sweep
 *     recorded in the remediation report).
 */

const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0177-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, fileName);
  writeFileSync(path, text);
  return path;
}

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });

/** One stateful contract with a 2-slot array and a helper; `body` is bump()'s first statement. */
const arrayProbe = (name: string, imports: string, members: string, helper: string, body: string, tail = '') =>
  `import { StatefulSmartContract, assert, FixedArray${imports} } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  arr: FixedArray<bigint, 2> = [0n, 0n];
${members}  constructor(${members ? 'pkh: Addr' : ''}) { super(${members ? 'pkh' : ''});${members ? ' this.pkh = pkh;' : ''} }
${helper}
  public bump(v: bigint) {
    ${body}
${tail}    assert(v > 0n);
  }
}
`;

const DATA = `  private emitData(): bigint {
    this.addDataOutput(0n, toByteString('6a01ff'));
    return 1n;
  }`;
const SEQ = `  private seqIdx(): bigint {
    assert(extractHashSequence(this.txPreimage) !== toByteString('0000000000000000000000000000000000000000000000000000000000000000'));
    return 1n;
  }`;
const OUT = `  private emitOut(): bigint {
    this.addOutput(1000n, 7n, 8n);
    return 1n;
  }`;
const PAY = `  private pay(): bigint {
    requireOutputP2PKH(0n, this.pkh, 1000n);
    return 1n;
  }`;
const PAY_MEMBERS = '  readonly pkh: Addr;\n';
const PAY_TAIL = '    this.addOutput(1000n, this.arr[0], this.arr[1]);\n';

const data = (name: string, body: string) => arrayProbe(name, ', toByteString', '', DATA, body);
const seq = (name: string, body: string) => arrayProbe(name, ', extractHashSequence, toByteString', '', SEQ, body);
const out = (name: string, body: string) => arrayProbe(name, '', '', OUT, body);
const pay = (name: string, body: string) =>
  arrayProbe(name, ', Addr, requireOutputP2PKH', PAY_MEMBERS, PAY, body, PAY_TAIL);

/** DATA's helper plus a second (read-only) array used as an index table. */
const nested = (name: string, body: string) =>
  data(name, body).replace(
    '  arr: FixedArray<bigint, 2> = [0n, 0n];\n',
    '  arr: FixedArray<bigint, 2> = [0n, 0n];\n  readonly idx: FixedArray<bigint, 2> = [1n, 0n];\n',
  );

const incA = (name: string, body: string) => `import { StatefulSmartContract, assert, extractSigHashType, FixedArray } from 'runar-lang';

class ${name} extends StatefulSmartContract {
  c: FixedArray<bigint, 2> = [0n, 0n];

  constructor() {
    super();
  }

  public bump() {
    ${body}
  }
}
`;

/** [hidden-call shape, its `const k = CALL` control], both must compile identically. */
const PAIRS: { name: string; hid: string; ctl: string }[] = [
  { name: 'DataHid', hid: data('DataHid', 'this.arr[this.emitData()]++;'), ctl: data('DataHid', 'const k = this.emitData(); this.arr[k]++;') },
  { name: 'DataHidPre', hid: data('DataHidPre', '++this.arr[this.emitData()];'), ctl: data('DataHidPre', 'const k = this.emitData(); ++this.arr[k];') },
  { name: 'DataHidDec', hid: data('DataHidDec', 'this.arr[this.emitData()]--;'), ctl: data('DataHidDec', 'const k = this.emitData(); this.arr[k]--;') },
  { name: 'SeqHid', hid: seq('SeqHid', 'this.arr[this.seqIdx()]++;'), ctl: seq('SeqHid', 'const k = this.seqIdx(); this.arr[k]++;') },
  { name: 'SeqHidPre', hid: seq('SeqHidPre', '++this.arr[this.seqIdx()];'), ctl: seq('SeqHidPre', 'const k = this.seqIdx(); ++this.arr[k];') },
  { name: 'SeqHidDec', hid: seq('SeqHidDec', 'this.arr[this.seqIdx()]--;'), ctl: seq('SeqHidDec', 'const k = this.seqIdx(); this.arr[k]--;') },
  // Nested index: the call sits in the index of the index.
  {
    name: 'DataHidNested',
    hid: nested('DataHidNested', 'this.arr[this.idx[this.emitData()]]++;'),
    ctl: nested('DataHidNested', 'const k = this.emitData(); this.arr[this.idx[k]]++;'),
  },
  {
    name: 'IncA',
    hid: incA('IncA', 'this.c[extractSigHashType(this.txPreimage) - 65n]++;'),
    ctl: incA('IncA', 'const k = extractSigHashType(this.txPreimage) - 65n; this.c[k]++;'),
  },
  // Control of the control: the assignment-TARGET spelling, which every walker
  // already visited, agrees at HEAD and must keep agreeing.
  { name: 'DataAsg', hid: data('DataAsg', 'this.arr[this.emitData()] = 5n;'), ctl: data('DataAsg', 'const k = this.emitData(); this.arr[k] = 5n;') },
];

const D27 = "method 'bump' writes contract state after the last addOutput() on a path";
const MIXES = "method 'bump' mixes requireOutputP2PKH() with this.addOutput()/addRawOutput()";
const R127 = "Output intrinsic 'addDataOutput' (reached through private method 'emitData') cannot be called inside a loop body";

/** Shapes every tier must refuse, with the sentence its control is refused with. */
const REFUSED: { name: string; src: string; diag: string }[] = [
  { name: 'IncOutHid', src: out('IncOutHid', 'this.arr[this.emitOut()]++;'), diag: D27 },
  { name: 'IncOutHidDec', src: out('IncOutHidDec', '--this.arr[this.emitOut()];'), diag: D27 },
  { name: 'IncOutCtl', src: out('IncOutCtl', 'const k = this.emitOut(); this.arr[k]++;'), diag: D27 },
  { name: 'PayHid', src: pay('PayHid', 'this.arr[this.pay()]++;'), diag: MIXES },
  { name: 'PayHidDec', src: pay('PayHidDec', 'this.arr[this.pay()]--;'), diag: MIXES },
  { name: 'PayCtl', src: pay('PayCtl', 'const k = this.pay(); this.arr[k]++;'), diag: MIXES },
  { name: 'DataLoop', src: data('DataLoop', 'for (let i = 0n; i < 2n; i++) { this.arr[this.emitData()]++; }'), diag: R127 },
];

interface Shape {
  methods: { name: string; params: string[]; sigHashType: number | null }[];
  stateFields: string[];
}

/** The ABI + stateFields a tier's artifact declares (sigHashType absent = ALL|FORKID). */
function shapeOf(artifact: {
  abi: { methods: { name: string; params: { name: string }[]; isPublic?: boolean; sigHashType?: number }[] };
  stateFields?: { name: string }[];
}): Shape {
  return {
    methods: artifact.abi.methods
      .filter((m) => m.isPublic !== false)
      .map((m) => ({ name: m.name, params: m.params.map((p) => p.name), sigHashType: m.sigHashType ?? null })),
    stateFields: (artifact.stateFields ?? []).map((f) => f.name),
  };
}

/** The deployable artifact a tier writes for `input` (same tier CLI, artifact mode). */
function artifactShape(tier: Tier, input: string, fold: boolean): Shape {
  const args = tier.argsFor(input).filter((a) => a !== '--hex');
  if (!fold) args.push('--disable-constant-folding');
  let file: string | undefined;
  if (tier.id === 'ts') {
    file = mkdtempSync(join(dir, 'ts-art-'));
    args.push('-o', file);
  } else if (tier.id === 'java') {
    file = join(mkdtempSync(join(dir, 'java-art-')), 'a.json');
    args.push('--emit-artifact', file, '--hex');
  }
  const res = spawnSync(tier.cmd!, [...tier.prefix, ...args], {
    cwd: tier.cwd,
    encoding: 'utf-8',
    timeout: tier.timeoutMs,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.status !== 0) throw new Error(`${tier.id} artifact run failed: ${res.stderr}\n${res.stdout}`);
  let text: string;
  if (tier.id === 'ts') {
    const base = input.split('/').pop()!.replace(/\.ts$/, '.json');
    text = readFileSync(join(file!, base), 'utf8');
  } else if (tier.id === 'java') {
    text = readFileSync(file!, 'utf8');
  } else {
    // Warnings may precede the JSON; zig prints a trailer after it.
    const s = res.stdout;
    const start = s.search(/^\{/m);
    text = s.slice(start, s.lastIndexOf('}') + 1);
  }
  return shapeOf(JSON.parse(text));
}

describe('F-0177: a call inside a ++/-- operand is seen by every effect and field scan', () => {
  it('tier coverage (vacuity guard)', () => {
    expect(TIERS.length).toBeGreaterThan(0);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const p of PAIRS) {
    for (const tier of TIERS) {
      for (const fold of [true, false]) {
        const t = fold ? tier : foldOff(tier);
        it(`${tier.id} fold ${fold ? 'ON' : 'OFF'}: ${p.name} compiles exactly as its \`const k\` control`, () => {
          const hid = write(p.hid, `${p.name}.runar.ts`);
          const ctl = write(p.ctl, `${p.name}.runar.ts`);
          expect(compileHex(t, hid)).toBe(compileHex(t, ctl));
          expect(artifactShape(tier, hid, fold)).toEqual(artifactShape(tier, ctl, fold));
        });
      }
    }
    // Cross-tier: the hidden-call shape is ONE program — every tier emits the
    // same hex and declares the same ABI + stateFields.
    for (const fold of [true, false]) {
      it(`every tier fold ${fold ? 'ON' : 'OFF'}: ${p.name} emits one script and one artifact shape`, () => {
        const hid = write(p.hid, `${p.name}.runar.ts`);
        const hexes = new Set(TIERS.map((tier) => compileHex(fold ? tier : foldOff(tier), hid)));
        expect([...hexes]).toHaveLength(1);
        const shapes = new Set(TIERS.map((tier) => JSON.stringify(artifactShape(tier, hid, fold))));
        expect([...shapes]).toHaveLength(1);
      });
    }
  }

  for (const r of REFUSED) {
    for (const tier of TIERS) {
      for (const fold of [true, false]) {
        const t = fold ? tier : foldOff(tier);
        it(`${tier.id} fold ${fold ? 'ON' : 'OFF'}: ${r.name} is refused with the shared sentence`, () => {
          const { verdict, diag } = judge(t, write(r.src, `${r.name}.runar.ts`));
          expect(verdict, `${tier.id} accepted ${r.name}`).toBe('rejected');
          expect(diag).toContain(r.diag);
        });
      }
    }
  }

  // Execution (TS reference): the SDK-built honest bump() of DataHid must
  // satisfy its own script. At HEAD it carried SIGHASH_SINGLE|FORKID while the
  // continuation hashed the state output and the data output, so the script
  // refused every spend.
  for (const fold of [true, false]) {
    it(`ts fold ${fold ? 'ON' : 'OFF'}: DataHid's honest bump() is accepted on @bsv/sdk Spend`, async () => {
      const compiled = compile(PAIRS[0]!.hid, { fileName: 'DataHid.runar.ts', disableConstantFolding: !fold });
      expect(compiled.artifact, (compiled.diagnostics ?? []).map((d) => d.message).join('; ')).toBeTruthy();
      const key = testKey('alice');
      const signer = new LocalSigner(key.privKey);
      const provider = new MockProvider();
      provider.addUtxo(await signer.getAddress(), {
        txid: key.privKey.slice(0, 64),
        outputIndex: 0,
        satoshis: 500_000,
        script: buildP2PKHScript(key.pubKey),
      });
      const contract = new RunarContract(compiled.artifact!, []);
      await contract.deploy(provider, signer, {});
      await contract.call('bump', [1n], provider, signer, {});
      const [deployHex, callHex] = provider.getBroadcastedTxs();
      const callTx = Transaction.fromHex(callHex!);
      // The data output the helper declares is in the transaction.
      expect(callTx.outputs.some((o) => o.lockingScript.toHex() === '6a01ff')).toBe(true);
      expect(validateContractInput(callTx, 0, Transaction.fromHex(deployHex!), 0)).toBe(true);
    });
  }
});

/**
 * F-0177 round 2 (review R1) — the D26 locktime-domain rule dropped the taint
 * of a `++` / `--` VALUE and ignored the write a `++` / `--` makes to its
 * local. Measured on the tree before the fix: ts, rust, python, ruby and java
 * ACCEPTED every `Lt*` shape below (go refused through its IR-level check),
 * while each `t = t + 1n` control was refused by all six:
 *
 *   LtPost / LtPre / LtDec  `const y = t++;` / `++t` / `t--`, then a height
 *                           gate on y with no pin.
 *   LtStmtPin               `assert(t < 500000000n); t++; assert(t >= 500n);`
 *                           (the control assignment makes t a derived value,
 *                           whose compare never counts as a pin).
 *   LtTsPin                 `t++; assert(t >= 500000000n);` counted as a
 *                           timestamp-domain pin of the READ, yet nLockTime
 *                           499999999 (a block height) satisfies it.
 *
 * The fix: in every tier a `++`/`--` value carries its operand's level
 * (DERIVED when tainted, like a propagating unary), and a `++`/`--` of a local
 * is one more binding of that local, derived from it, exactly as
 * `t = t + 1n` is.
 *
 * Proves, per available tier, fold ON and OFF: each Lt* shape is refused with
 * the shared D26 sentence; the pinned shape (a direct-read pin, then `t++`)
 * and a `++` of an unrelated local still compile, to one script across tiers.
 * Does NOT prove: execution (a refused program has no script); surfaces other
 * than .runar.ts.
 */
const D26 = 'compares extractLocktime against a lower bound without pinning the locktime domain';

const lt = (name: string, body: string) => `import { StatefulSmartContract, assert, extractLocktime, extractSequence } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  n: bigint = 0n;
  constructor() { super(); }
  public bump(v: bigint) {
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);
${body}
    this.n = this.n + 1n;
    assert(v > 0n);
  }
}
`;
const READ = '    let t = extractLocktime(this.txPreimage);\n';

const LT_REFUSED: { name: string; src: string }[] = [
  { name: 'LtPost', src: lt('LtPost', `${READ}    const y = t++;\n    assert(y >= 500n);`) },
  { name: 'LtPre', src: lt('LtPre', `${READ}    const y = ++t;\n    assert(y >= 500n);`) },
  { name: 'LtDec', src: lt('LtDec', `${READ}    const y = t--;\n    assert(y >= 500n);`) },
  { name: 'LtPreDec', src: lt('LtPreDec', `${READ}    const y = --t;\n    assert(y >= 500n);`) },
  { name: 'LtCtl', src: lt('LtCtl', `${READ}    const y = t;\n    t = t + 1n;\n    assert(y >= 500n);`) },
  { name: 'LtStmtPin', src: lt('LtStmtPin', `${READ}    assert(t < 500000000n);\n    t++;\n    assert(t >= 500n);`) },
  { name: 'LtStmtPinCtl', src: lt('LtStmtPinCtl', `${READ}    assert(t < 500000000n);\n    t = t + 1n;\n    assert(t >= 500n);`) },
  { name: 'LtTsPin', src: lt('LtTsPin', `${READ}    t++;\n    assert(t >= 500000000n);\n    assert(t >= 1700000000n);`) },
];

const LT_ACCEPTED: { name: string; src: string }[] = [
  {
    name: 'LtPinned',
    src: lt('LtPinned', `    assert(extractLocktime(this.txPreimage) < 500000000n);\n${READ}    const y = t++;\n    assert(y >= 500n);`),
  },
  {
    name: 'LtUnrelated',
    src: lt('LtUnrelated', `    let c = v;\n    c++;\n    const t = extractLocktime(this.txPreimage);\n    assert(t < 500000000n);\n    assert(t >= 500n);\n    assert(c > 1n);`),
  },
];

describe('F-0177 round 2: the locktime-domain rule sees through ++/--', () => {
  for (const r of LT_REFUSED) {
    for (const tier of TIERS) {
      for (const fold of [true, false]) {
        const t = fold ? tier : foldOff(tier);
        it(`${tier.id} fold ${fold ? 'ON' : 'OFF'}: ${r.name} is refused with the D26 sentence`, () => {
          const { verdict, diag } = judge(t, write(r.src, `${r.name}.runar.ts`));
          expect(verdict, `${tier.id} accepted ${r.name}`).toBe('rejected');
          expect(diag).toContain(`method 'bump' ${D26}`);
        });
      }
    }
  }
  for (const a of LT_ACCEPTED) {
    for (const fold of [true, false]) {
      it(`every tier fold ${fold ? 'ON' : 'OFF'}: ${a.name} compiles to one script`, () => {
        const input = write(a.src, `${a.name}.runar.ts`);
        const hexes = new Set(TIERS.map((tier) => compileHex(fold ? tier : foldOff(tier), input)));
        expect([...hexes]).toHaveLength(1);
      });
    }
  }
});
