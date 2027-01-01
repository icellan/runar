import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import type { ANFProgram, RunarArtifact } from 'runar-ir-schema';
import { AssertionFailureError, OnChainUnverifiableError, executeOnChainAuthoritative } from '../index.js';

// F-0227: executeOnChainAuthoritative over compiled stateful methods, from the
// cross-SDK vectors in conformance/sdk-preimage.
//
// Proves: Spend accepts the recorded transactions, and the interpreter accepts
// the preimages of the terminal ones with the state unchanged; a preimage that
// hashes to the given sighash but carries another state, sighash type or field
// is refused; a method with a continuation is refused, because the interpreter
// cannot rebuild its outputs; so is a preimage that carries another script
// than the artifact and the constructor arguments give, or any without the
// artifact. A preimage whose sighash type or version the method's check does
// not use is refused, and so is a signature over another digest than the
// supplied one, and a method with an asm() span. A parameter and a property of
// one name are two values.

type Json = null | boolean | string | Json[] | { [k: string]: Json };
interface VectorCase {
  name: string;
  method: string;
  state: Record<string, Json>;
  args: Record<string, Json>;
  sighash: string;
  refused: null | 'assert' | 'abort' | 'state' | 'continuation' | 'script' | 'argument' | 'build' | 'recompile' | 'digest' | 'version' | 'asm';
  scriptCodeParams?: Json;
}
interface Program {
  constructorArgs: Json[];
  cases: VectorCase[];
  anf: ANFProgram;
  artifact: Json;
}

const vectors = JSON.parse(readFileSync(
  resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-preimage/vectors.json'), 'utf8',
)) as {
  spentOutput: { script: string; satoshis: number | string };
  spends: Record<string, string>;
  stateless: Program;
  asm: Program;
} & Program;

const revive = (v: Json): unknown => {
  if (typeof v === 'string') return /^-?\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v;
  if (Array.isArray(v)) return v.map(revive);
  if (v !== null && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, revive(x)]));
  return v;
};

const run = (program: Program, c: VectorCase, bytes = false, withArtifact = true) => {
  const args = revive(c.args) as Record<string, unknown>;
  if (bytes) {
    for (const name of ['txPreimage', 'preimage']) {
      if (name in args) args[name] = Uint8Array.from(Buffer.from(args[name] as string, 'hex'));
    }
  }
  const artifact = {
    ...(revive(program.artifact) as object),
    ...(c.scriptCodeParams ? { scriptCodeParams: revive(c.scriptCodeParams) } : {}),
  } as RunarArtifact;
  return executeOnChainAuthoritative(
    program.anf, c.method, revive(c.state) as Record<string, unknown>, args,
    revive(program.constructorArgs) as unknown[],
    { sighash: c.sighash, ...(withArtifact ? { artifact } : {}) },
  );
};

describe('F-0227 vectors: the recorded transactions', () => {
  for (const [method, txHex] of Object.entries(vectors.spends)) {
    it(`Spend accepts ${method}`, () => {
      const tx = Transaction.fromHex(txHex);
      const input = tx.inputs[0]!;
      const others = tx.inputs.slice(1).map((i, at) => ({
        inputIndex: at + 1, sourceTXID: i.sourceTXID!, sourceOutputIndex: i.sourceOutputIndex, sequence: i.sequence,
      }));
      const spend = new Spend({
        sourceTXID: input.sourceTXID!, sourceOutputIndex: input.sourceOutputIndex,
        sourceSatoshis: Number(vectors.spentOutput.satoshis),
        lockingScript: LockingScript.fromHex(vectors.spentOutput.script),
        transactionVersion: tx.version, otherInputs: others as never, outputs: tx.outputs as never,
        unlockingScript: input.unlockingScript!, inputIndex: 0, inputSequence: input.sequence!, lockTime: tx.lockTime,
      });
      expect(spend.validate()).toBe(true);
    });
  }
});

for (const [title, program] of [['stateful', vectors], ['stateless', vectors.stateless], ['asm', vectors.asm]] as const) {
  describe(`F-0227: executeOnChainAuthoritative over a compiled ${title} method`, () => {
    for (const c of program.cases) {
      it(`${c.method}: ${c.name}: ${c.refused === null ? 'accepted' : `refused (${c.refused})`}`, () => {
        if (c.refused === null) {
          expect(run(program, c).state).toEqual(revive(c.state));
          expect(run(program, c, true).state).toEqual(revive(c.state));
          expect(() => run(program, c, false, false)).toThrow(/the artifact is needed/);
          return;
        }
        let err: unknown;
        try { run(program, c); } catch (e) { err = e; }
        expect(err).toBeInstanceOf(Error);
        expect(err instanceof AssertionFailureError).toBe(c.refused !== 'abort');
        expect(err instanceof OnChainUnverifiableError).toBe(!['assert', 'abort'].includes(c.refused));
        expect((err as Error).message).toMatch({
          assert: /assert failed/, abort: /abort/, state: /does not carry the state/,
          continuation: /cannot be rebuilt off-chain/, script: /is not the script of this contract/,
          argument: /is not a SigHashPreimage argument of the method/,
          build: /script cannot be built/,
          recompile: /compile the contract again with a current compiler/,
          digest: /covers another digest than the supplied sighash/,
          version: /needs a transaction with nVersion greater than 1/,
          asm: /asm\(\) span .* cannot be checked off-chain/,
        }[c.refused]);
      });
    }
  });
}
