import { describe, it, expect, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, missingTierIds, type Tier } from './tier-harness.js';
import { isCiEnv } from '../env.js';

// F-0622 (CL-BUG-377) — the rest of a statement after a call to a private
// helper that adds an output keeps the line of that statement.
//
// Such a helper is lowered inside the caller. Six tiers (not Zig) set the
// current location to "none" after each statement, so after the helper's last
// statement the rest of the caller's statement had no line in the source map.
//
// What this proves: the line of the operator after the call, in every tier.
// What it does NOT prove: that the seven source maps are equal.
//
// Locally the Zig row fails until compilers/zig/zig-out/bin/runar-zig is
// rebuilt from this source (CI pins Zig 0.16.0).

const ALL = buildSourceTiers();
const TIERS = ALL.filter((t) => t.cmd !== null);
const DIR = mkdtempSync(join(tmpdir(), 'f0622-'));
afterAll(() => rmSync(DIR, { recursive: true, force: true }));

const SOURCE = `import { StatefulSmartContract, assert } from 'runar-lang';
class Probe extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  private send(v: bigint): bigint {
    this.addOutput(1000n, v);
    return v + 2n;
  }
  public go(a: bigint, b: bigint) {
    const r = this.send(a) * 3n;
    assert(r > b);
  }
}
`;
const SRC = join(DIR, 'Probe.runar.ts');
writeFileSync(SRC, SOURCE);
const CALL_LINE = SOURCE.split('\n').findIndex((l) => l.includes('* 3n')) + 1;

interface Artifact {
  script: string;
  sourceMap: { mappings: { opcodeIndex: number; line: number }[] };
}

const OP_MUL = 0x95;

/** The opcodes of a script, one per source-map index. */
function opcodes(hex: string): number[] {
  const b = Buffer.from(hex, 'hex');
  const ops: number[] = [];
  for (let i = 0; i < b.length; ) {
    const op = b[i++]!;
    ops.push(op);
    if (op <= 75) i += op;
    else if (op === 76) i += 1 + b[i]!;
    else if (op === 77) i += 2 + b.readUInt16LE(i);
  }
  return ops;
}

/** TS and Java write the artifact to a file, the others to stdout. */
function artifact(tier: Tier): Artifact {
  const file = join(DIR, tier.id === 'ts' ? 'Probe.runar.json' : `${tier.id}.json`);
  const args =
    tier.id === 'ts' ? [SRC, '-o', DIR]
    : tier.id === 'zig' ? ['compile', SRC]
    : tier.id === 'java' ? ['--source', SRC, '--emit-artifact', file]
    : ['--source', SRC];
  const stdout = execFileSync(tier.cmd!, [...tier.prefix, ...args], { cwd: tier.cwd, timeout: tier.timeoutMs, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 26 });
  return JSON.parse(tier.id === 'ts' || tier.id === 'java' ? readFileSync(file, 'utf8') : stdout);
}

describe('F-0622: source location after an inlined helper', () => {
  it('every tier is present in CI', () => {
    expect(TIERS.length).toBeGreaterThan(0);
    if (isCiEnv(process.env)) expect(missingTierIds(ALL)).toEqual([]);
  });

  for (const tier of TIERS) {
    it(tier.id, () => {
      const art = artifact(tier);
      // The last one: the preimage check at the start also contains 0x95.
      const at = opcodes(art.script).lastIndexOf(OP_MUL);
      expect(art.sourceMap.mappings.find((m) => m.opcodeIndex === at)?.line).toBe(CALL_LINE);
    }, 600_000);
  }
});
