/**
 * F-0488: a property holds the exact bytes the method wrote to it.
 *
 * `OP_LSHIFT` / `OP_RSHIFT` and the bitwise opcodes keep their operand's width,
 * so a result can be non-minimal: `1 >> 1` leaves the one byte 0x00, where the
 * minimal zero is empty. `lowerUpdateProp` only renames the stack slot, so a
 * later read of the property in the same method sees those bytes. The ANF and
 * AST interpreters re-minimised the value at the property instead. They passed
 * a spend that a node aborts, and refused one that a node accepts (OP_AND on
 * unequal widths).
 *
 * Every case is first run as a real transaction through `Spend.validate()`,
 * built from explicit state with the ANF removed, so that verdict does not
 * depend on either interpreter. Between calls the state is re-encoded at a
 * fixed width and read back through OP_BIN2NUM, so the width never outlives a
 * call.
 */
import { describe, expect, it } from 'vitest';
import { compile } from 'runar-compiler';
import { TestContract } from 'runar-testing';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { computeNewState, executeStrict } from '../anf-interpreter.js';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { buildP2PKHScript } from '../script-utils.js';
import { LocalSigner } from '../signers/local.js';

const FILE = 'Raw.runar.ts';

function source(body: string, helpers = ''): string {
  return `import { StatefulSmartContract, assert } from 'runar-lang';

export class Raw extends StatefulSmartContract {
  v: bigint;

  constructor(v: bigint) {
    super(v);
    this.v = v;
  }
  ${helpers}
  public f(x: bigint, k: bigint): void { ${body} }
}`;
}

interface Case {
  name: string;
  body: string;
  helpers?: string;
  x: bigint;
  k: bigint;
  /** The value the script commits, or null when it aborts on a non-minimal operand. */
  v: bigint | null;
  /** The value to put in the continuation of an aborting case. */
  wrong?: bigint;
}

const WRITE = 'private w(x: bigint, k: bigint): void { this.v = x >> k; }';
const READ = 'private r(): bigint { return this.v + 1n; }';

const CASES: Case[] = [
  { name: 'non-minimal zero read by +', body: 'this.v = x >> k; this.v = this.v + 1n;', x: 1n, k: 1n, v: null, wrong: 1n },
  { name: 'minimal shift result read by +', body: 'this.v = x >> k; this.v = this.v + 1n;', x: 2n, k: 1n, v: 2n },
  { name: 'width kept for a later &', body: 'this.v = x << k; this.v = this.v & 5n;', x: 2n, k: 8n, v: 0n },
  { name: 'property overwritten by a minimal value', body: 'this.v = x >> k; this.v = k; this.v = this.v + 1n;', x: 1n, k: 1n, v: 2n },
  { name: 'written in an if arm', body: 'if (k > 0n) { this.v = x >> k; } this.v = this.v + 1n;', x: 1n, k: 1n, v: null, wrong: 1n },
  { name: 'written by a helper', helpers: WRITE, body: 'this.w(x, k); this.v = this.v + 1n;', x: 1n, k: 1n, v: null, wrong: 1n },
  { name: 'read by a helper', helpers: READ, body: 'this.v = x >> k; this.v = this.r();', x: 1n, k: 1n, v: null, wrong: 1n },
  { name: 'overwritten by a helper', helpers: 'private z(k: bigint): void { this.v = k; }', body: 'this.v = x >> k; this.z(k); this.v = this.v + 1n;', x: 1n, k: 1n, v: 2n },
];

const NON_MINIMAL = /non-minimal/i;

function artifactOf(c: Case, disableConstantFolding: boolean): RunarArtifact {
  const r = compile(source(c.body, c.helpers), { fileName: FILE, disableConstantFolding });
  if (!r.artifact) throw new Error(r.diagnostics.map((d) => d.message).join('; '));
  return r.artifact as RunarArtifact;
}

/** Spend the deployed contract on the engine, committing `v` as the new state. */
async function spend(artifact: RunarArtifact, c: Case, v: bigint): Promise<boolean> {
  const signer = new LocalSigner('1'.repeat(63) + '7');
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32), outputIndex: 0, satoshis: 1_000_000,
    script: buildP2PKHScript(await signer.getPublicKey()),
  });
  const contract = new RunarContract({ ...artifact, anf: undefined } as RunarArtifact, [7n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 50_000 });
  await contract.call('f', [c.x, c.k], { newState: { v } });
  const [deployTx, tx] = provider.getBroadcastedTxs().map((h) => Transaction.fromHex(h));
  const input = tx!.inputs[0]!;
  const spent = deployTx!.outputs[0]!;
  return new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: spent.satoshis!,
    lockingScript: LockingScript.fromHex(spent.lockingScript.toHex()),
    transactionVersion: tx!.version,
    otherInputs: tx!.inputs.slice(1) as never,
    outputs: tx!.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis ?? 0 })),
    unlockingScript: input.unlockingScript!,
    inputIndex: 0,
    inputSequence: input.sequence ?? 0xffffffff,
    lockTime: tx!.lockTime,
  }).validate();
}

for (const foldOff of [false, true]) {
  describe(`F-0488: property bytes within one call (constant folding ${foldOff ? 'off' : 'on'})`, () => {
    for (const c of CASES) {
      it(`script: ${c.name}`, async () => {
        const artifact = artifactOf(c, foldOff);
        if (c.v === null) {
          await expect(spend(artifact, c, c.wrong!)).rejects.toThrow(/minimal/i);
        } else {
          expect(await spend(artifact, c, c.v)).toBe(true);
        }
      });

      it(`ANF interpreter: ${c.name}`, () => {
        const anf = artifactOf(c, foldOff).anf!;
        const args = { x: c.x, k: c.k };
        for (const run of [
          () => executeStrict(anf, 'f', { v: 7n }, args, [7n]).state,
          () => computeNewState(anf, 'f', { v: 7n }, args, [7n]),
        ]) {
          if (c.v === null) expect(run).toThrow(NON_MINIMAL);
          else expect(run()).toMatchObject({ v: c.v });
        }
      });
    }
  });
}

describe('F-0488: TestContract', () => {
  for (const c of CASES) {
    it(c.name, () => {
      const tc = TestContract.fromSource(source(c.body, c.helpers), { v: 7n }, FILE);
      const r = tc.call('f', { x: c.x, k: c.k });
      if (c.v === null) {
        expect(r.success).toBe(false);
        expect(r.error).toMatch(NON_MINIMAL);
        expect(tc.state).toEqual({ v: 7n });
      } else {
        expect(r.error).toBeUndefined();
        expect(tc.state).toEqual({ v: c.v });
      }
    });
  }

  it('the width does not outlive the call', () => {
    const src = source(
      'if (k > 0n) { this.v = x >> k; } else { this.v = this.v + 1n; }',
    );
    const tc = TestContract.fromSource(src, { v: 7n }, FILE);
    expect(tc.call('f', { x: 1n, k: 1n }).success).toBe(true);
    expect(tc.call('f', { x: 0n, k: 0n }).error).toBeUndefined();
    expect(tc.state).toEqual({ v: 1n });
  });
});
