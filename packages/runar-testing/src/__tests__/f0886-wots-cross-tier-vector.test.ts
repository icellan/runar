/**
 * F-0886 (CL-GAP-348) — a WOTS+ vector that is NOT self-signed.
 *
 * Every Python WOTS test signs and verifies with the same Python module, so a
 * verifier that agrees with its own signer but not with the on-chain
 * `verifyWOTS` would pass them all. The vector file
 * packages/runar-py/tests/vectors/wots_ts_signed.json is signed by the
 * TypeScript tier (`crypto/wots.ts`). THIS test is the proof side: each case is
 * executed through the compiled `verifyWOTS` locking script on @bsv/sdk Spend
 * (`ScriptExecutionContract`) and must give the verdict recorded in the file;
 * the Python suite then replays the same file against `runar.wots.wots_verify`.
 *
 * It also regenerates the vector from the recorded seed with the TS signer and
 * requires byte equality, so the file cannot drift from what the TS tier signs.
 *
 * Proves: the compiled script accepts the two valid signatures and rejects the
 * five tampered / mismatched / truncated ones, for the Python-replayed bytes.
 * Does not prove: anything about Go, Rust, Zig, Ruby or Java WOTS verifiers
 * (their own tests), or WOTS+ the RFC 8391 variant (`verifyWOTSPlus`).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ScriptExecutionContract } from '../script-execution.js';
import { wotsKeygen, wotsSign } from '../crypto/wots.js';

const VECTOR_PATH = join(__dirname, '..', '..', '..', 'runar-py', 'tests', 'vectors', 'wots_ts_signed.json');

interface Vector {
  seed: string;
  pubSeed: string;
  pk: string;
  cases: Array<{ name: string; msg: string; sig: string; expected: boolean }>;
}
const vector: Vector = JSON.parse(readFileSync(VECTOR_PATH, 'utf8'));

const fromHex = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');

const SOURCE = `
class PQWallet extends SmartContract {
  readonly pubkey: ByteString;
  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }
  public spend(msg: ByteString, sig: ByteString) {
    assert(verifyWOTS(msg, sig, this.pubkey));
  }
}
`;

describe('F-0886: TS-signed WOTS+ vector against the compiled verifyWOTS script', () => {
  it('the vector still equals what the TS signer produces from the recorded seed', () => {
    const { sk, pk } = wotsKeygen(fromHex(vector.seed), fromHex(vector.pubSeed));
    expect(toHex(pk)).toBe(vector.pk);
    for (const c of vector.cases.filter((c) => c.expected)) {
      expect(toHex(wotsSign(fromHex(c.msg), sk, fromHex(vector.pubSeed))), c.name).toBe(c.sig);
    }
  });

  const compiled = ScriptExecutionContract.fromSource(SOURCE, { pubkey: vector.pk });

  for (const c of vector.cases) {
    it(`compiled script ${c.expected ? 'ACCEPTS' : 'REJECTS'}: ${c.name}`, () => {
      const r = compiled.execute('spend', [c.msg, c.sig]);
      expect(r.success, r.error).toBe(c.expected);
    });
  }

  it('the file mixes accepting and rejecting cases (a verdict-only-false file would prove nothing)', () => {
    expect(vector.cases.filter((c) => c.expected).length).toBeGreaterThanOrEqual(2);
    expect(vector.cases.filter((c) => !c.expected).length).toBeGreaterThanOrEqual(4);
  });
});
