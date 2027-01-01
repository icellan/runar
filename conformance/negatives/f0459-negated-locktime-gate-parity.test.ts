import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { compile, lowerToANF, parse } from '../../packages/runar-compiler/src/index.js';
import { locktimeDomainMessage } from '../../packages/runar-compiler/src/passes/locktime-domain.js';
import { ScriptVM } from '../../packages/runar-testing/src/vm/script-vm.js';
import { encodeScriptNumber, hexToBytes } from '../../packages/runar-testing/src/vm/utils.js';
import { runStatefulSpend } from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { buildIrTiers, buildSourceTiers, compileHex, judge, REPO, type Tier } from './tier-harness.js';

/**
 * F-0459 — D26 recognised a block-height lock only when it was written as a
 * lower-bound compare, so the same lock written any other way compiled with
 * no locktime-domain pin.
 *
 * The defect. D26 refuses `extractLocktime(p) >= H` on a path with no asserted
 * domain pin, because consensus reads an nLockTime of 500000000 or more as a
 * Unix timestamp and any past timestamp passes a height gate at once. The rule
 * keyed on the operator. `assert(!(extractLocktime(p) < H))`,
 * `assert(within(extractLocktime(p), H, MAX))`, `assert(max(extractLocktime(p),
 * H) === extractLocktime(p))`, `assert(-extractLocktime(p) <= -H)`,
 * `if (extractLocktime(p) < H) { assert(false); }` and dozens of variants are
 * the same gate, and all seven tiers compiled them. Executed at HEAD
 * 6605cca5c on @bsv/sdk Spend (sequence guard present, H =
 * 800000): nLockTime 799999 failed, 800000 passed, and 1700000000 PASSED.
 *
 * The fix, in every tier's source rule and --ir rule: each value carries a
 * level that says whether a boolean's true / false outcome relies on a large
 * locktime, or pins the domain, and the gate is charged where that outcome is
 * consumed (an assert, a branch, a property store, a builtin that fails).
 *
 * The review of the first fix found routes it did not charge; this file and the
 * corpus now cover them: an operator that fails on one side of a boolean value
 * (B1), an equality through an encoding round trip (B2), an encoding whose
 * value does not fit (B3), a locktime stored in a property or committed in an
 * output with no pin (B4), and a witness or property an equality ties to the
 * locktime and that is compared in its place.
 *
 * What this proves, per tier, fold ON and fold OFF:
 *   - the three spellings of the finding, written on each of the nine source
 *     surfaces (the tracked Auction example with its gate re-spelled and its
 *     pin removed), are refused with the shared D26 sentence, and so is the
 *     locktime stored in a property;
 *   - the same programs with the pin kept compile, to one hex across tiers;
 *   - hand-written --ir no source lowers to (a branch whose only failing arm
 *     sits next to a constant, and a number used as a boolean) is refused
 *     unpinned and compiles to one hex pinned;
 *   - executed (TS bytes, @bsv/sdk Spend): no spelling lets a spend with a
 *     timestamp nLockTime through (at HEAD this test fails because the spend
 *     is ACCEPTED), and each pinned control rejects the timestamp and the
 *     height below the gate and accepts the gate height.
 * The rest of the spellings are rows of locktime-domain-cases.json, which every
 * tier's own unit suite, gk-frontend-parity.test.ts (source) and
 * ir-release-trap.test.ts (--ir) replay.
 * What it does NOT prove:
 *   - anything about a locktime read by slicing the raw preimage instead of
 *     extractLocktime: no tier sees that as a locktime read, and a height lock
 *     written on it still compiles with no pin (recorded in the remediation
 *     report);
 *   - by a whole spend, B1, B3 and the bitwise operators: the corpus holds them
 *     at compile level only, because the SDK's own pre-flight refuses to build
 *     the failing call below the lock. That `&`, `|` and `^` abort on a number
 *     of another length is executed here on a witness instead of a locktime;
 *   - execution of the other six tiers' bytes beyond their equality with the
 *     executed TS bytes.
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0459-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

function write(text: string, fileName: string): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), fileName);
  writeFileSync(path, text);
  return path;
}

/** One surface: the tracked Auction, its locktime read, deadline, and the gate and pin lines. */
interface Surface {
  file: string;
  gate: string;
  pin: string;
  notBelow: string;
  within: string;
  max: string;
  stored: string;
}
const infix = (file: string, lt: string, d: string, fns: [string, string], wrap: (e: string) => string, store: (e: string) => string, not = '!', eq = '===', sfx = ''): Surface => ({
  file,
  gate: wrap(`${lt} >= ${d}`),
  pin: wrap(`${lt} < 500000000${sfx}`),
  notBelow: wrap(`${not}(${lt} < ${d})`),
  within: wrap(`${fns[0]}(${lt}, ${d}, 4294967295${sfx})`),
  max: wrap(`${fns[1]}(${lt}, ${d}) ${eq} ${lt}`),
  stored: store(lt),
});
const JAVA_LT = 'Bigint.of(extractLocktime(this.txPreimage))';
const SURFACES: Surface[] = [
  infix('examples/ts/auction/Auction.runar.ts', 'extractLocktime(this.txPreimage)', 'this.deadline', ['within', 'max'], (e) => `assert(${e});`, (e) => `this.highestBid = ${e};`, '!', '===', 'n'),
  infix('examples/sol/auction/Auction.runar.sol', 'extractLocktime(this.txPreimage)', 'this.deadline', ['within', 'max'], (e) => `require(${e});`, (e) => `this.highestBid = ${e};`, '!', '=='),
  infix('examples/move/auction/Auction.runar.move', 'extract_locktime(contract.tx_preimage)', 'contract.deadline', ['within', 'max'], (e) => `assert!(${e}, 0);`, (e) => `contract.highest_bid = ${e};`, '!', '=='),
  infix('examples/go/auction/Auction.runar.go', 'runar.ExtractLocktime(c.TxPreimage)', 'c.Deadline', ['runar.Within', 'runar.Max'], (e) => `runar.Assert(${e})`, (e) => `c.HighestBid = ${e}`, '!', '=='),
  infix('examples/rust/auction/Auction.runar.rs', 'extract_locktime(&self.tx_preimage)', 'self.deadline', ['within', 'max'], (e) => `assert!(${e});`, (e) => `self.highest_bid = ${e};`, '!', '=='),
  infix('examples/python/auction/Auction.runar.py', 'extract_locktime(self.tx_preimage)', 'self.deadline', ['within', 'max'], (e) => `assert_(${e})`, (e) => `self.highest_bid = ${e}`, 'not ', '=='),
  infix('examples/zig/auction/Auction.runar.zig', 'runar.extractLocktime(ctx.txPreimage)', 'self.deadline', ['runar.within', 'runar.max'], (e) => `runar.assert(${e});`, (e) => `self.highestBid = ${e};`, '!', '=='),
  infix('examples/ruby/auction/Auction.runar.rb', 'extract_locktime(@tx_preimage)', '@deadline', ['within', 'max'], (e) => `assert ${e}`, (e) => `@highest_bid = ${e}`, '!', '=='),
  {
    file: 'examples/java/src/main/java/runar/examples/auction/Auction.runar.java',
    gate: `assertThat(${JAVA_LT}.ge(this.deadline));`,
    pin: `assertThat(${JAVA_LT}.lt(Bigint.of(500000000L)));`,
    notBelow: `assertThat(!${JAVA_LT}.lt(this.deadline));`,
    within: `assertThat(within(${JAVA_LT}, this.deadline, Bigint.of(4294967295L)));`,
    max: `assertThat(max(${JAVA_LT}, this.deadline).eq(${JAVA_LT}));`,
    stored: `this.highestBid = ${JAVA_LT};`,
  },
];

const SPELLINGS = ['notBelow', 'within', 'max', 'stored'] as const;

/** The Auction with its gate re-spelled (or replaced by a store of the locktime), and its pin kept or removed. */
function program(s: Surface, spelling: (typeof SPELLINGS)[number], pinned: boolean): string {
  const text = readFileSync(join(REPO, s.file), 'utf8');
  for (const line of [s.gate, s.pin]) {
    if (text.split(line).length !== 2) throw new Error(`${s.file}: expected exactly one \`${line}\``);
  }
  const gated = text.replace(s.gate, () => s[spelling]);
  return pinned ? gated : gated.replace(s.pin, () => '');
}

/** Stateful probe for the executed half: a block-height lock at 800000. */
const LT = 'extractLocktime(this.txPreimage)';
const probe = (gate: string, pinned: boolean, params = '') => `import { StatefulSmartContract, assert, bin2num, cat, extractLocktime, extractSequence, max, num2bin, toByteString, within } from 'runar-lang';

class Probe extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public bump(${params}) {
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);
${pinned ? `    assert(${LT} < 500000000n);\n` : ''}    ${gate}
    this.count = this.count + 1n;
  }
}
`;
/** Name, gate, and whether the method takes the locktime as a witness `w`. */
const EXECUTED: Array<[string, string, boolean?]> = [
  ['negated upper bound', `assert(!(${LT} < 800000n));`],
  ['within', `assert(within(${LT}, 800000n, 4294967295n));`],
  ['max', `assert(max(${LT}, 800000n) === ${LT});`],
  ['negated numbers', `assert(-${LT} <= -800000n);`],
  ['branch that fails', `if (${LT} < 800000n) { assert(false); }`],
  [
    'encoding round trip',
    `assert(bin2num(cat(num2bin(${LT} - 800000n, 4n), toByteString('00'))) === ${LT} - 800000n);`,
  ],
  [
    'encoding round trip, one side',
    `const d = ${LT} - 800000n; const x = bin2num(cat(num2bin(d, 4n), toByteString('00'))) - d; assert(x === 0n);`,
  ],
  ['stored, then compared', `this.count = ${LT}; assert(this.count >= 800000n);`],
  ['stored maximum', `this.count = max(${LT}, 800000n); assert(this.count === ${LT});`],
  ['witness equal to the locktime', `assert(${LT} === w); assert(w >= 800000n);`, true],
];

/** Spend the probe at `lockTime` with a non-final sequence, so consensus enforces the locktime. */
async function spend(source: string, lockTime: number, witness = false): Promise<boolean> {
  const r = await runStatefulSpend({
    source,
    fileName: 'Probe.runar.ts',
    method: 'bump',
    args: witness ? [BigInt(lockTime)] : [],
    constructorArgs: [0n],
    signerKey: 'alice',
    lockTime,
    sequence: 0xfffffffe,
  });
  expect(r.reachedEngine, r.vmError).toBe(true);
  return r.vmAccepted;
}

describe('F-0459: D26 sees a block-height lock however it is written', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const [name, gate, witness] of EXECUTED) {
    const params = witness ? 'w: bigint' : '';
    it(`executed: no spend with nLockTime 1700000000 passes the height lock: ${name}`, async () => {
      const source = probe(gate, false, params);
      const r = compile(source, { fileName: 'Probe.runar.ts' });
      // Before the fix the contract compiles and the theft spend is accepted.
      if (r.success) {
        expect(await spend(source, 799999, witness), 'below the lock').toBe(false);
        expect(await spend(source, 1700000000, witness), 'a timestamp nLockTime').toBe(false);
      }
      expect(r.diagnostics.map((d) => d.message)).toContain(locktimeDomainMessage('bump'));
    }, 300_000);

    it(`executed: the pinned control holds: ${name}`, async () => {
      const source = probe(gate, true, params);
      expect(await spend(source, 799999, witness), 'below the lock').toBe(false);
      expect(await spend(source, 800000, witness), 'at the lock').toBe(true);
      expect(await spend(source, 1700000000, witness), 'a timestamp nLockTime').toBe(false);
    }, 300_000);
  }

  for (const op of ['&', '|', '^']) {
    it(`executed: \`${op}\` on numbers of unequal length aborts the script, so it can be a lower bound`, () => {
      const r = compile(
        `import { SmartContract, assert } from 'runar-lang';
class Len extends SmartContract {
  constructor() { super(); }
  public go(n: bigint) { assert(((n + 7588608n) ${op} 2130706431n) !== 5n); }
}`,
        { fileName: 'Len.runar.ts' },
      );
      expect(r.success, r.diagnostics.map((d) => d.message).join('; ')).toBe(true);
      const run = (n: bigint) => {
        const num = encodeScriptNumber(n);
        return new ScriptVM().execute(new Uint8Array([num.length, ...num]), hexToBytes(r.artifact!.script));
      };
      expect(run(799999n).success).toBe(false);
      expect(run(799999n).error).toMatch(/same size/);
      expect(run(800000n).success).toBe(true);
      expect(run(1700000000n).success).toBe(true);
    });
  }

  for (const s of SURFACES) {
    const fileName = basename(s.file);
    for (const spelling of SPELLINGS) {
      it(`${fileName} ${spelling}: refused unpinned, one hex pinned`, () => {
        const bad = write(program(s, spelling, false), fileName);
        const good = write(program(s, spelling, true), fileName);
        const got: Record<string, string> = {};
        const expected: Record<string, string> = {};
        for (const off of [false, true]) {
          const hexes = new Set<string>();
          for (const tier of TIERS) {
            const t = off ? foldOff(tier) : tier;
            const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
            expected[key] = 'rejected';
            const r = judge(t, bad);
            got[key] =
              r.verdict === 'accepted'
                ? 'ACCEPTED'
                : /without pinning the locktime domain/.test(r.diag)
                  ? 'rejected'
                  : `rejected with wrong diagnostic: ${r.diag.slice(-240)}`;
            hexes.add(compileHex(t, good));
          }
          expect(hexes.size, `all tiers agree (fold ${off ? 'off' : 'on'})`).toBe(1);
        }
        expect(got).toEqual(expected);
      }, 900_000);
    }
  }

  /** Bindings put into a lowered method right after `q`, which no source lowers to. */
  const konst = (value: boolean) => ({ kind: 'load_const', value });
  const failing = [{ name: 'hf', value: konst(false) }, { name: 'ha', value: { kind: 'assert', value: 'hf' } }];
  const HAND_WRITTEN: Array<[string, string, string, unknown[]]> = [
    [
      'a failing arm beside a constant',
      'lt < 800000n',
      '',
      [{ name: 'hx', value: { kind: 'if', cond: 'q', then: failing, else: [{ name: 'hu', value: konst(true) }] } }],
    ],
    [
      'a number as a branch condition',
      'lt - w',
      'assert(w >= 800000n);',
      [{ name: 'hx', value: { kind: 'if', cond: 'q', then: failing, else: [] } }],
    ],
    [
      'a negated number',
      'lt - w',
      'assert(w >= 800000n);',
      [{ name: 'hx', value: { kind: 'unary_op', op: '!', operand: 'q' } }, { name: 'hy', value: { kind: 'assert', value: 'hx' } }],
    ],
    [
      'a number compared with a boolean, through a helper',
      'this.gap(lt, w)',
      'assert(w >= 800000n);',
      [
        { name: 'hf', value: konst(false) },
        { name: 'hx', value: { kind: 'bin_op', op: '===', left: 'q', right: 'hf' } },
        { name: 'hy', value: { kind: 'assert', value: 'hx' } },
      ],
    ],
    [
      'a boolean operand of `&`',
      'lt < 800000n',
      '',
      [{ name: 'hz', value: { kind: 'load_const', value: 0 } }, { name: 'hx', value: { kind: 'bin_op', op: '&', left: 'q', right: 'hz' } }],
    ],
    ['a boolean operand of `~`', 'lt < 800000n', '', [{ name: 'hx', value: { kind: 'unary_op', op: '~', operand: 'q' } }]],
    [
      'a boolean divisor',
      'lt < 800000n',
      '',
      [
        { name: 'hn', value: { kind: 'unary_op', op: '!', operand: 'q' } },
        { name: 'ho', value: { kind: 'load_const', value: 1 } },
        { name: 'hx', value: { kind: 'bin_op', op: '/', left: 'ho', right: 'hn' } },
      ],
    ],
  ];
  const IR_TIERS = buildIrTiers();
  it('has all seven --ir tiers', () => {
    expect(IR_TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });
  for (const [name, q, rest, inserted] of HAND_WRITTEN) {
    it(`hand-written --ir: ${name}: refused unpinned, one hex pinned`, () => {
      const irFile = (pinned: boolean): string => {
        const source = `class Probe extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public bump(w: bigint) {
    const lt = ${LT};
    ${pinned ? 'assert(lt < 500000000n);' : ''}
    const q = ${q};
    ${rest}
    this.count = this.count + 1n;
  }
  private gap(a: bigint, b: bigint): bigint { return a - b; }
}`;
        const anf = lowerToANF(parse(source, 'Probe.runar.ts').contract!);
        const ir = JSON.parse(JSON.stringify(anf, (_, v: unknown) => (typeof v === 'bigint' ? Number(v) : v))) as {
          methods: Array<{ name: string; body: Array<{ name: string }> }>;
        };
        const body = ir.methods.find((m) => m.name === 'bump')!.body;
        const at = body.findIndex((b) => b.name === 'q');
        expect(at).toBeGreaterThan(0);
        body.splice(at + 1, 0, ...(inserted as Array<{ name: string }>));
        return write(JSON.stringify(ir), 'probe.ir.json');
      };
      const bad = irFile(false);
      const good = irFile(true);
      const got = IR_TIERS.map((t) => {
        const r = judge(t, bad);
        return r.verdict === 'rejected' && /without pinning the locktime domain/.test(r.diag) ? 'refused' : `${t.id} ${r.verdict}: ${r.diag.slice(-160)}`;
      });
      expect(got).toEqual(IR_TIERS.map(() => 'refused'));
      expect(new Set(IR_TIERS.map((t) => compileHex(t, good))).size, 'all tiers agree').toBe(1);
    }, 300_000);
  }
});
