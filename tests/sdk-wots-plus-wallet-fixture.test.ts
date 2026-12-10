/**
 * The cross-SDK WOTS+ wallet fixture is checked against oracles independent
 * of the TypeScript helper that generated it:
 * - the recorded spend re-executes on @bsv/sdk's Spend (real secp256k1 and the
 *   compiled verifyWOTSPlus script), here, not through MockProvider;
 * - every WOTS+ signature verifies with runar-testing's separate node:crypto
 *   WOTS+ implementation, over sha256 of the recorded ECDSA signature;
 * - public key, hash, address words, unlocking pushes and locking-script hash
 *   are recomputed from the template and the inputs.
 * It also runs the fixture generator in --check mode and checks that every
 * SDK's copy of the template is byte-identical. These live here, not under
 * conformance/, because the conformance CI job runs nightly only.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { LockingScript, Spend, Transaction, UnlockingScript } from '@bsv/sdk';
import { wotsPlusVerify } from '../packages/runar-testing/src/crypto/wots-plus.js';

interface Case {
  name: string;
  input: { index: number; layer: number; tree: string; ecdsaPubKeyHash: string; ecdsaSig: string; ecdsaPubKey: string };
  expected: {
    otsAddress: string; ltreeAddress: string; publicKey: string; publicKeyHash: string;
    lockingScriptSha256: string; digest: string; wotsSig: string; unlockingScript: string;
  };
  spendTx?: { hex: string; inputIndex: number; prevout: { script: string; satoshis: number } };
}
const here = (p: string): string => readFileSync(new URL(p, import.meta.url), 'utf8');
const fixture = JSON.parse(here('../conformance/sdk-wots-plus-wallet/fixture.json')) as { cases: Case[] };
const TEMPLATE_JSON = here('../packages/runar-sdk/templates/post-quantum-wots-plus-wallet.json');
const template = JSON.parse(TEMPLATE_JSON) as {
  artifact: { script: string };
};
const sha256 = (hex: string): string => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
const u8 = (hex: string): Uint8Array => new Uint8Array(Buffer.from(hex, 'hex'));
const be4 = (n: number): string => (n >>> 0).toString(16).padStart(8, '0');

function push(h: string): string {
  const n = h.length / 2;
  if (n <= 75) return n.toString(16).padStart(2, '0') + h;
  if (n <= 255) return '4c' + n.toString(16).padStart(2, '0') + h;
  return '4d' + (n & 255).toString(16).padStart(2, '0') + (n >> 8).toString(16).padStart(2, '0') + h;
}

const SDK_TEMPLATE_COPIES = [
  'packages/runar-go/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-rs/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-py/runar/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-zig/src/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-rb/lib/runar/templates/post-quantum-wots-plus-wallet.json',
  'packages/runar-java/src/main/resources/runar/lang/sdk/templates/post-quantum-wots-plus-wallet.json',
];

describe('cross-SDK WOTS+ wallet fixture', () => {
  it('every SDK carries a byte-identical copy of the template', () => {
    for (const p of SDK_TEMPLATE_COPIES) expect(here(`../${p}`), p).toBe(TEMPLATE_JSON);
  });

  it('the fixture is what the TypeScript helper produces today (generate.ts --check)', () => {
    const r = spawnSync(process.execPath, ['--import', 'tsx', 'conformance/sdk-wots-plus-wallet/generate.ts', '--check'], {
      cwd: new URL('..', import.meta.url).pathname,
      encoding: 'utf8',
    });
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(0);
  }, 120_000);

  it('has the real spend plus index-0, index-max and multi-tree cases', () => {
    expect(fixture.cases.map((c) => c.name)).toEqual(['spend', 'index-0', 'index-max', 'multi-tree']);
  });

  it('the recorded spend executes on @bsv/sdk Spend', () => {
    const c = fixture.cases[0]!;
    const tx = Transaction.fromHex(c.spendTx!.hex);
    const i = c.spendTx!.inputIndex;
    const input = tx.inputs[i]!;
    expect(input.unlockingScript!.toHex()).toBe(c.expected.unlockingScript);
    const spend = new Spend({
      sourceTXID: input.sourceTXID!,
      sourceOutputIndex: input.sourceOutputIndex,
      sourceSatoshis: c.spendTx!.prevout.satoshis,
      lockingScript: LockingScript.fromHex(c.spendTx!.prevout.script),
      transactionVersion: tx.version,
      otherInputs: tx.inputs.filter((_, j) => j !== i),
      outputs: tx.outputs,
      inputIndex: i,
      unlockingScript: UnlockingScript.fromHex(c.expected.unlockingScript),
      inputSequence: input.sequence ?? 0xffffffff,
      lockTime: tx.lockTime,
    });
    expect(spend.validate()).toBe(true);
    expect(sha256(c.spendTx!.prevout.script)).toBe(c.expected.lockingScriptSha256);
  });

  for (const c of fixture.cases) {
    it(`${c.name}: values recompute independently`, () => {
      const { input, expected: e } = c;
      const tree = BigInt(input.tree);
      const prefix = be4(input.layer) + be4(Number(tree >> 32n)) + be4(Number(tree & 0xffffffffn));
      expect(e.otsAddress).toBe(prefix + be4(0) + be4(input.index));
      expect(e.ltreeAddress).toBe(prefix + be4(1) + be4(input.index));
      expect(e.publicKey.slice(64, 104)).toBe(e.otsAddress);
      expect(e.publicKey.slice(104, 144)).toBe(e.ltreeAddress);
      expect(e.publicKeyHash).toBe(sha256(e.publicKey));
      expect(e.digest).toBe(sha256(input.ecdsaSig));
      expect(input.ecdsaSig.slice(-2)).toBe('41');
      expect(wotsPlusVerify(u8(e.digest), u8(e.wotsSig), u8(e.publicKey))).toBe(true);
      expect(e.unlockingScript).toBe(push(e.wotsSig) + push(e.publicKey) + push(input.ecdsaSig) + push(input.ecdsaPubKey));
      const s = template.artifact.script;
      const filled = s.slice(0, 4) + '14' + input.ecdsaPubKeyHash + s.slice(6, 18) + '20' + e.publicKeyHash + s.slice(20);
      expect(sha256(filled)).toBe(e.lockingScriptSha256);
    });
  }
});
