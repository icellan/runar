/**
 * Rule S4 of ir-ref-scope.ts: an object of a `method_call` may share its name with
 * a value of the other arm of an `if` around the call. The frontends number the
 * block that ends the then-arm from the temporary the else-arm starts with, so
 * `if (flag > 0n) { this.a = 1n; } else { this.h0(); }` binds `t15` to a write in
 * one arm and to `@this` in the other, and `--ir` refused the compiler's own output.
 *
 * Proves, for the TypeScript tier: the emitted IR of each source in
 * conformance/negatives/ir-method-call-object-cases.json compiles to the script of
 * the source, in both fold modes; the states worked out by hand from the source are
 * accepted on @bsv/sdk's `Spend` through every arm; and the cases that state
 * `withoutTheRule` do compile to a wrong script when the rule is skipped.
 * Does not prove: the other six tiers (conformance/negatives/ir-method-call-object.test.ts).
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { compile, compileFromANF, emit, loadANFFromJSON, lowerToStack } from 'runar-compiler';
import { LocalSigner, MockProvider, RunarContract } from 'runar-sdk';
import { LockingScript, PrivateKey, UnlockingScript } from '@bsv/sdk';
import { CONSENSUS_SPEND_CONTEXT, newConsensusSpend } from '../consensus-spend.js';

interface Case { name: string; ir: unknown; source?: string; withoutTheRule?: { accepts: string[]; rejects: string[] } }
const CORPUS = JSON.parse(
  readFileSync(join(__dirname, '../../../../conformance/negatives/ir-method-call-object-cases.json'), 'utf8'),
) as { accept: Case[]; cases: Case[] };
const fromSource = CORPUS.accept.filter((c) => c.source !== undefined);
const wrong = CORPUS.cases.filter((c) => c.withoutTheRule !== undefined);
const load = (ir: unknown) => loadANFFromJSON(JSON.stringify(ir, (_k, v) => (typeof v === 'bigint' ? Number(v) : v)));
const PRIV = PrivateKey.fromString('b1'.repeat(32), 16);

function build(source: string, disableConstantFolding: boolean) {
  const r = compile(source, { fileName: 'Two.runar.ts', disableConstantFolding });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r;
}

/** Property a after go(5, flag) from a=100, b=200; broadcast validation runs the IR's script on Spend. */
async function aAfter(c: Case, flag: bigint): Promise<string> {
  const ir = compileFromANF(load(c.ir), { disableConstantFolding: true });
  const artifact = {
    ...build(c.source!, true).artifact!,
    script: ir.scriptHex!,
    constructorSlots: ir.constructorSlots,
    codeSeparatorIndex: ir.codeSeparatorIndices?.at(-1),
    codeSeparatorIndices: ir.codeSeparatorIndices,
  };
  const signer = new LocalSigner(PRIV.toString());
  const provider = new MockProvider();
  provider.enableBroadcastValidation();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: `76a914${PRIV.toPublicKey().toHash('hex') as string}88ac`,
  });
  const contract = new RunarContract(artifact as never, [100n, 200n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 1000 });
  await contract.call('go', [5n, flag], { satoshis: 1000 });
  return String(contract.state.a);
}

function spends(lockingHex: string, unlockingHex: string): boolean {
  try {
    return newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromHex(lockingHex),
      unlockingScript: UnlockingScript.fromHex(unlockingHex),
      otherInputs: [],
      outputs: [],
    }).validate();
  } catch {
    return false;
  }
}

describe('a method_call object may share its name with a value of the other arm', () => {
  it('has the cases', () => {
    expect(fromSource).toHaveLength(4);
    expect(wrong).toHaveLength(3);
  });

  for (const c of fromSource) {
    it.each([true, false])(`${c.name}: the emitted IR compiles to the script of the source (folding off: %s)`, (off) => {
      const r = build(c.source!, off);
      expect(compileFromANF(load(r.anf), { disableConstantFolding: off }).scriptHex).toBe(r.artifact!.script);
      expect(compileFromANF(load(c.ir), { disableConstantFolding: off }).scriptHex).toBe(r.artifact!.script);
    });
  }

  it.each([
    ['compiler-output-helper-in-the-other-arm', { 1: '1', 0: '7' }],
    ['compiler-output-helper-in-the-other-arm-in-a-loop', { 3: '115', 1: '7', 0: '7' }],
    ['compiler-output-nested-arms', { 2: '5', 1: '1', 0: '7' }],
  ])('%s spends to the state its source computes', async (name, after) => {
    const c = fromSource.find((x) => x.name === name)!;
    for (const [flag, a] of Object.entries(after)) expect(await aAfter(c, BigInt(flag))).toBe(a);
  });

  it.each(wrong)('$name: the script it would give accepts the older value', (c) => {
    const hex = emit(lowerToStack(load(c.ir))).scriptHex;
    expect(c.withoutTheRule!.accepts.map((u) => spends(hex, u))).toEqual([true]);
    expect(c.withoutTheRule!.rejects.map((u) => spends(hex, u))).toEqual([false]);
    expect(() => compileFromANF(load(c.ir))).toThrow('which is not bound to @this only');
  });
});
