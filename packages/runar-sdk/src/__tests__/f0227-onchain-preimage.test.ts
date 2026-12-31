import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LockingScript, Spend, Transaction } from '@bsv/sdk';
import type { ANFProgram } from 'runar-ir-schema';
import { AssertionFailureError, OnChainUnverifiableError, executeOnChainAuthoritative } from '../index.js';

// F-0227: executeOnChainAuthoritative over compiled stateful methods, from the
// cross-SDK vectors in conformance/sdk-preimage.
//
// Proves: Spend accepts the recorded transactions, and the interpreter accepts
// the preimages of the terminal ones with the state unchanged; a preimage that
// hashes to the given sighash but carries another state, sighash type or field
// is refused; a method with a continuation is refused, because the interpreter
// cannot rebuild its outputs.

type Json = null | boolean | string | Json[] | { [k: string]: Json };
interface VectorCase {
  name: string;
  method: string;
  state: Record<string, Json>;
  args: Record<string, Json>;
  sighash: string;
  refused: null | 'assert' | 'abort' | 'state' | 'continuation';
}

const vectors = JSON.parse(readFileSync(
  resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-preimage/vectors.json'), 'utf8',
)) as {
  constructorArgs: Json[];
  spentOutput: { script: string; satoshis: number | string };
  spends: Record<string, string>;
  cases: VectorCase[];
  anf: ANFProgram;
};

const revive = (v: Json): unknown => {
  if (typeof v === 'string') return /^-?\d+n$/.test(v) ? BigInt(v.slice(0, -1)) : v;
  if (Array.isArray(v)) return v.map(revive);
  if (v !== null && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, revive(x)]));
  return v;
};

const run = (c: VectorCase, bytes = false) => {
  const args = revive(c.args) as Record<string, unknown>;
  if (bytes) args['txPreimage'] = Uint8Array.from(Buffer.from(args['txPreimage'] as string, 'hex'));
  return executeOnChainAuthoritative(
    vectors.anf, c.method, revive(c.state) as Record<string, unknown>, args,
    revive(vectors.constructorArgs) as unknown[], { sighash: c.sighash },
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

describe('F-0227: executeOnChainAuthoritative over a compiled stateful method', () => {
  for (const c of vectors.cases) {
    it(`${c.method}: ${c.name}: ${c.refused === null ? 'accepted' : `refused (${c.refused})`}`, () => {
      if (c.refused === null) {
        expect(run(c).state).toEqual(revive(c.state));
        expect(run(c, true).state).toEqual(revive(c.state));
        return;
      }
      let err: unknown;
      try { run(c); } catch (e) { err = e; }
      expect(err).toBeInstanceOf(Error);
      expect(err instanceof AssertionFailureError).toBe(c.refused !== 'abort');
      expect(err instanceof OnChainUnverifiableError).toBe(c.refused === 'state' || c.refused === 'continuation');
      expect((err as Error).message).toMatch({
        assert: /assert failed/, abort: /abort/, state: /does not carry the state/,
        continuation: /cannot be rebuilt off-chain/,
      }[c.refused]);
    });
  }
});
