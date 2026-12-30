import { describe, it, expect } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ScriptVM } from '../../packages/runar-testing/src/vm/script-vm.js';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';

/**
 * Issue #320: `pack(n)` is the MINIMAL script-number encoding of `n`.
 *
 * Every tier used to lower `pack` to nothing, so it returned whatever bytes
 * were on the stack. An unlocking argument is chosen by the spender and may be
 * padded: with n = 0500 the script produced 0500 where the source semantics
 * (interpreters, Lean `evalPack?`) say 05, so a covenant that rebuilds an
 * output from `pack(n)` could be given different bytes for the same number.
 *
 * `pack` now lowers to OP_BIN2NUM OP_SIZE OP_NUM2BIN (81 82 80). `unpack` was
 * already OP_BIN2NUM.
 *
 * What this proves: every available tier emits the pinned bytes in both fold
 * modes, and those bytes, run on the @bsv/sdk interpreter, accept exactly the
 * minimal encoding for minimal and padded arguments. The expected encodings
 * are written out by hand, not derived from an encoder under test.
 */
const contract = (name: string, params: string, body: string) =>
  `import { SmartContract, assert, ByteString, pack, unpack, cat } from 'runar-lang';

class ${name} extends SmartContract {
  constructor() {
    super();
  }

  public go(${params}) {
    ${body}
  }
}
`;

const CASES = [
  { name: 'PackEqParam', params: 'b: ByteString, n: bigint', body: 'assert(pack(n) === b);', hex: '8182807c87' },
  { name: 'PackCat', params: 'a: ByteString, b: ByteString, n: bigint', body: 'assert(cat(pack(n), a) === b);', hex: '8182807b7e7c87' },
  { name: 'UnpackEq', params: 'a: ByteString, n: bigint', body: 'assert(unpack(a) === n);', hex: '7c817c9c' },
  { name: 'RoundTrip', params: 'n: bigint', body: 'assert(unpack(pack(n)) === n);', hex: '76818280817c9c' },
];

const DIR = mkdtempSync(join(tmpdir(), 'i320-pack-'));
const tiers = buildSourceTiers().filter((t) => t.cmd !== null);
const foldOff = (t: Tier): Tier => ({
  ...t,
  argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'],
});

describe('#320: pack / unpack emit the same bytes in every tier', () => {
  it('the TS reference tier and at least one peer are available', () => {
    expect(tiers.find((t) => t.id === 'ts')).toBeDefined();
    expect(tiers.length).toBeGreaterThanOrEqual(2);
  });

  for (const c of CASES) {
    const file = join(DIR, `${c.name}.runar.ts`);
    writeFileSync(file, contract(c.name, c.params, c.body));
    for (const tier of tiers) {
      for (const mode of ['fold-ON', 'fold-OFF'] as const) {
        it(`${tier.id} ${mode} compiles \`${c.body}\``, () => {
          expect(compileHex(mode === 'fold-ON' ? tier : foldOff(tier), file)).toBe(c.hex);
        }, tier.timeoutMs);
      }
    }
  }
});

describe('#320: the pinned pack script accepts exactly the minimal encoding', () => {
  const vm = new ScriptVM();
  const push = (h: string) => (h === '' ? '00' : (h.length / 2).toString(16).padStart(2, '0') + h);
  /** Unlocks `go(b, n)` with raw stack bytes against PackEqParam. */
  const accepts = (b: string, n: string) => vm.executeHex(push(b) + push(n) + CASES[0]!.hex).success;

  // [value, minimal encoding, non-minimal encodings of the same value]
  const VECTORS: [string, string, string[]][] = [
    ['0', '', ['00', '80', '0000', '0080']],
    ['1', '01', ['0100', '010000']],
    ['-1', '81', ['0180', '010080']],
    ['5', '05', ['0500']],
    ['127', '7f', ['7f00']],
    ['128', '8000', ['800000']],
    ['-127', 'ff', ['7f80']],
    ['-128', '8080', ['800080']],
    ['255', 'ff00', ['ff0000']],
    ['256', '0001', ['000100']],
    ['-32768', '008080', ['00800080']],
    ['2^31', '0000008000', ['000000800000']],
    ['2^64', '000000000000000001', ['00000000000000000100']],
  ];
  for (const [value, minimal, padded] of VECTORS) {
    it(`pack(${value})`, () => {
      expect(accepts(minimal, minimal)).toBe(true);
      for (const p of padded) {
        expect(accepts(minimal, p), `n pushed as ${p} must pack to '${minimal}'`).toBe(true);
        expect(accepts(p, p), `pack must not echo the padded bytes ${p}`).toBe(false);
      }
    });
  }
});
