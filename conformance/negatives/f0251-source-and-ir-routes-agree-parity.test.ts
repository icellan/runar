import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { compile } from 'runar-compiler';
import { Tier, buildSourceTiers, buildIrTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0251 (CL-BUG-072): a tier's source route and its `--ir` route must agree.
 *
 * `Mix` is a legal contract whose `else` arm emits three outputs. Joining
 * them mints two `cat` temporaries after the method's name counter was synced
 * back, so the temporaries that follow the `if` reused one of the names (t33
 * twice). N-101 requires the injected scaffolding to be bound exactly once.
 * The Go `--source` route, the Rust library source route and every `--ir`
 * route run that rule and refused the contract; the other source routes do not
 * run it and compiled it.
 *
 * `LtBare` and `RabBare` are the two sources of the report: a locktime gate
 * and a Rabin check behind a bare-called private helper.
 *
 * What this proves: every available tier compiles `Mix` from source to one
 * script, and its `--ir` route compiles the TS reference's ANF of `Mix` to the
 * same script; that script is the one the six accepting tiers emitted before
 * the fix; every tier refuses `LtBare` and `RabBare` from source.
 * What it does NOT prove: the script's behaviour on chain (see
 * sdk-call/branch-three-outputs.test.ts), the library entry
 * points (each tier's own F-0251 test), or that no other shape separates the
 * routes.
 */
const MIX = `import { StatefulSmartContract, ByteString } from 'runar-lang';
export class Mix extends StatefulSmartContract {
  n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public go(c: boolean, d: ByteString) {
    if (c) {
      this.addOutput(1000n, this.n + 2n);
      this.addDataOutput(0n, d);
    } else {
      this.addOutput(2000n, this.n + 5n);
      this.addOutput(3000n, this.n + 6n);
      this.addDataOutput(1n, d);
    }
  }
}
`;
/**
 * Emitted by ts, rust, python, ruby and java before the fix too. The script in
 * the sdk-output vector `branch-three-outputs` (same contract body), which
 * sdk-call/branch-three-outputs.test.ts spends.
 */
const MIX_SHA = '389ddb62cc5a95cd7e6b5d1154dbbeeef930c27c4d1f920a8cb7d1ef2b6fc46a';

const LT_BARE = `import { SmartContract, assert, SigHashPreimage, checkPreimage, extractLocktime } from 'runar-lang';
export class LtBare extends SmartContract {
  readonly t: bigint;
  constructor(t: bigint) { super(t); this.t = t; }
  private gate(p: SigHashPreimage): boolean { return extractLocktime(p) >= 800000n; }
  public unlock(txPreimage: SigHashPreimage) {
    assert(checkPreimage(txPreimage));
    assert(gate(txPreimage));
  }
}
`;
const RAB_BARE = `import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';
export class RabBare extends SmartContract {
  readonly n: RabinPubKey;
  constructor(n: RabinPubKey) { super(n); this.n = n; }
  private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return verifyRabinSig(m, s, p, k);
  }
  public a(m: ByteString, s: RabinSig, p: ByteString) { assert(this.check(m, s, p, this.n)); }
  public b(m: ByteString, s: RabinSig, p: ByteString, evil: RabinPubKey) { assert(check(m, s, p, evil)); }
}
`;

const present = (tiers: Tier[]) => tiers.filter((t) => t.cmd !== null);
const SOURCE = present(buildSourceTiers());
const IR = present(buildIrTiers());

describe('F-0251: source and --ir routes agree', () => {
  let dir = '';
  const files: Record<string, string> = {};
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'f0251-'));
    for (const [name, src] of [['Mix', MIX], ['LtBare', LT_BARE], ['RabBare', RAB_BARE]] as const) {
      files[name] = join(dir, `${name}.runar.ts`);
      writeFileSync(files[name]!, src);
    }
    const { anf } = compile(MIX, { fileName: 'Mix.runar.ts', disableConstantFolding: true });
    files.ir = join(dir, 'Mix.ir.json');
    writeFileSync(files.ir, JSON.stringify(anf, (_k, v) => (typeof v === 'bigint' ? Number(v) : v)));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('CI has all seven tiers', () => {
    if (!isCiEnv(process.env)) return;
    expect(SOURCE.map((t) => t.id).sort()).toEqual(['go', 'java', 'python', 'ruby', 'rust', 'ts', 'zig']);
    expect(IR.length).toBe(7);
  });

  it('the sdk-output vector holds this script', () => {
    const input = join(__dirname, '../sdk-output/tests/branch-three-outputs/input.json');
    expect(sha(JSON.parse(readFileSync(input, 'utf8')).artifact.script)).toBe(MIX_SHA);
  });

  const sha = (hex: string) => createHash('sha256').update(hex).digest('hex');
  for (const tier of SOURCE) {
    it(`${tier.id} --source compiles Mix`, () => {
      expect(sha(compileHex(tier, files.Mix!))).toBe(MIX_SHA);
    });
    it(`${tier.id} --source refuses LtBare and RabBare`, () => {
      const lt = judge(tier, files.LtBare!);
      expect(lt.verdict).toBe('rejected');
      expect(lt.diag).toContain('without pinning the locktime domain');
      const rab = judge(tier, files.RabBare!);
      expect(rab.verdict).toBe('rejected');
      expect(rab.diag).toContain('verifyRabinSig public key (4th argument) must be a contract property or a literal');
    });
  }
  for (const tier of IR) {
    it(`${tier.id} --ir compiles Mix to the same script`, () => {
      expect(sha(compileHex(tier, files.ir!))).toBe(MIX_SHA);
    });
  }
});
