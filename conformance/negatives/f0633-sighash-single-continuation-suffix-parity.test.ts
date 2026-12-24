import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, type Tier } from './tier-harness.js';

/**
 * F-0633 (CL-BUG-401) — the `@sighash SINGLE` multi-output refusal reads the
 * same in every tier, including the " + state continuation" suffix when the
 * auto-injected continuation is one of the counted outputs.
 *
 * The defect was Zig-only and in the text only: sighash_validate.zig counted
 * the continuation in "binds 2 outputs" but printed "(0 addOutput + 1
 * addDataOutput)". Measured at HEAD e97a9684b (stale local Zig binary): Zig
 * lacks the suffix; ts, go, rust, python, ruby and java print it.
 *
 * What this proves: for the audit probe DataCont (state write + addDataOutput
 * under SINGLE|FORKID) every tier refuses with the identical sentence, fold
 * ON and fold OFF; for the control (an explicit addOutput + addDataOutput, no
 * injected continuation) every tier refuses with the identical sentence and
 * no suffix.
 * What it does NOT prove: the location prefix (tiers format it differently).
 *
 * Locally the Zig row of the probe fails until compilers/zig/zig-out/bin/runar-zig
 * is rebuilt from this source (CI pins Zig 0.16.0).
 */

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers();

const src = (write: string) => `import { StatefulSmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class DataCont extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  /** @sighash SINGLE|FORKID */
  public bump(d: ByteString) {
    ${write}
    this.addDataOutput(0n, d);
    assert(true);
  }
}
`;

const sentence = (parts: string) =>
  `@sighash SINGLE|FORKID: SINGLE commits ONLY to the output at this input's index, but this method binds 2 outputs (${parts}). Outputs beyond the same-index one are uncommitted and attacker-controllable. A SINGLE covenant must bind exactly one same-index output.`;

const CASES: { name: string; write: string; want: string }[] = [
  {
    name: 'audit probe DataCont: state write + addDataOutput (suffix printed)',
    write: 'this.count = this.count + 1n;',
    want: sentence('0 addOutput + 1 addDataOutput + state continuation'),
  },
  {
    name: 'control: explicit addOutput + addDataOutput (no suffix)',
    write: 'this.addOutput(1000n, this.count + 1n);',
    want: sentence('1 addOutput + 1 addDataOutput'),
  },
];

let dir = '';
let n = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0633-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});
function write(text: string): string {
  const sub = mkdtempSync(join(dir, `c${n++}-`));
  const path = join(sub, 'DataCont.runar.ts');
  writeFileSync(path, text);
  return path;
}

describe('F-0633: the SINGLE multi-output refusal is worded identically in every tier', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of CASES) {
    it(`refused with the shared sentence: ${c.name}`, () => {
      const path = write(src(c.write));
      const got: Record<string, string> = {};
      const expected: Record<string, string> = {};
      for (const tier of TIERS) {
        for (const off of [false, true]) {
          const key = `${tier.id} fold ${off ? 'off' : 'on'}`;
          expected[key] = 'rejected';
          const t = off ? foldOff(tier) : tier;
          const r = judge(t, path);
          got[key] =
            r.verdict === 'rejected'
              ? r.diag.includes(c.want)
                ? 'rejected'
                : `rejected with wrong diagnostic: ${r.diag.slice(-400)}`
              : `ACCEPTED: ${compileHex(t, path)}`;
        }
      }
      expect(got).toEqual(expected);
    }, 900_000);
  }
});
