/**
 * F-0148 (AG-BUG-051, NULLFAIL part): the TS acceptance oracle must apply the
 * NULLFAIL rule (BIP 146) that the project's regtest node enforces
 * (`integration/regtest.sh`, `acceptnonstdtxn=0`; node message "Signature must
 * be zero for failed CHECK(MULTI)SIG operation", see
 * `integration/ts/nullfail-multimethod.test.ts`).
 *
 * `@bsv/sdk`'s `Spend` only applies NULLFAIL behind an explicit `verifyFlags`
 * set, which no oracle passes, so an `OP_CHECKSIG` handed a NON-EMPTY,
 * well-formed signature that does not verify pushed false and the script went
 * on: `if (checkSig(badSig, pk)) {...} else {...}` was reported accepted.
 *
 * Every "bad" signature below is strict DER, low-S, sighash ALL|FORKID, and
 * signed over the REAL BIP-143 sighash of this spend by the WRONG key (bob for
 * alice's key), so the only rule it can trip is NULLFAIL — an encoding abort
 * (which `Spend` already applies) would make the red test fail for the wrong
 * reason.
 *
 * What this proves: through `newConsensusSpend(...).validate()` (the engine of
 * `runStatelessSigned`, `ScriptExecutionContract`, `validateContractInput` and
 * the tri-modal `Spend` leg) a failing CHECKSIG / CHECKMULTISIG with any
 * non-empty signature aborts; an all-empty failing check still pushes false
 * and the script continues; valid signatures are unaffected; the VERIFY
 * variants still reject; and the end-to-end `runStatelessSigned` oracle now
 * rejects a compiled OR-style checkSig contract spent with a wrong-key
 * signature (it accepted it before).
 *
 * What this does not prove: anything against a live node (the rule's node
 * behaviour is taken from the repo's regtest config and integration notes);
 * `ScriptVM` (a fragment runner, deliberately not routed through the oracle
 * constructor) is unchanged; behaviour when an `@bsv/sdk` script-verification
 * backend is registered (none is in this repo).
 */
import { describe, it, expect } from 'vitest';
import {
  Hash,
  LockingScript,
  PrivateKey,
  TransactionSignature,
  UnlockingScript,
} from '@bsv/sdk';
import { newConsensusSpend, CONSENSUS_SPEND_CONTEXT } from '../consensus-spend.js';
import { runStatelessSigned, testKey } from '../oracle/index.js';

const SCOPE = TransactionSignature.SIGHASH_ALL | TransactionSignature.SIGHASH_FORKID;

const ALICE = testKey('alice');
const BOB = testKey('bob');
const CHARLIE = testKey('charlie');
const DAVE = testKey('dave');

/** Checksig-format signature by `privHex` over this spend's real sighash. */
function sign(privHex: string, lockingAsm: string): string {
  const preimage = TransactionSignature.formatBytes({
    ...CONSENSUS_SPEND_CONTEXT,
    otherInputs: [],
    outputs: [],
    subscript: LockingScript.fromASM(lockingAsm),
    scope: SCOPE,
  });
  const sig = PrivateKey.fromHex(privHex).sign(Hash.sha256(Array.from(preimage)));
  const txSig = new TransactionSignature(sig.r, sig.s, SCOPE);
  // Precondition: well-formed, so only NULLFAIL can reject it.
  expect(txSig.hasLowS()).toBe(true);
  return Buffer.from(txSig.toChecksigFormat()).toString('hex');
}

function run(unlockingAsm: string, lockingAsm: string): { ok: boolean; error?: string } {
  try {
    const spend = newConsensusSpend({
      ...CONSENSUS_SPEND_CONTEXT,
      lockingScript: LockingScript.fromASM(lockingAsm),
      otherInputs: [],
      outputs: [],
      unlockingScript: UnlockingScript.fromASM(unlockingAsm),
    });
    return { ok: spend.validate() === true };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}

const NULLFAIL = /requires failing signatures to be empty/;

describe('F-0148: consensus oracle enforces NULLFAIL — OP_CHECKSIG', () => {
  // The result is dropped and OP_1 left, so the script succeeds whatever the
  // CHECKSIG pushed — unless the check itself aborts.
  const LOCK = `${ALICE.pubKey} OP_CHECKSIG OP_DROP OP_1`;

  it('a non-empty wrong-key signature ABORTS (was: pushed false, accepted)', () => {
    const r = run(sign(BOB.privKey, LOCK), LOCK);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(NULLFAIL);
    expect(r.error).toMatch(/OP_CHECKSIG/);
  });

  it('an empty signature still pushes false and the script continues', () => {
    expect(run('OP_0', LOCK)).toEqual({ ok: true });
  });

  it('a valid signature is unaffected', () => {
    expect(run(sign(ALICE.privKey, LOCK), LOCK)).toEqual({ ok: true });
  });

  it('OP_CHECKSIGVERIFY with a wrong-key signature still rejects', () => {
    const lock = `${ALICE.pubKey} OP_CHECKSIGVERIFY OP_1`;
    expect(run(sign(BOB.privKey, lock), lock).ok).toBe(false);
    expect(run(sign(ALICE.privKey, lock), lock)).toEqual({ ok: true });
  });
});

describe('F-0148: consensus oracle enforces NULLFAIL — OP_CHECKMULTISIG', () => {
  const KEYS = `${ALICE.pubKey} ${BOB.pubKey} ${CHARLIE.pubKey}`;
  const LOCK = `OP_2 ${KEYS} OP_3 OP_CHECKMULTISIG OP_DROP OP_1`;

  it('a valid 2-of-3 is unaffected', () => {
    const r = run(`OP_0 ${sign(ALICE.privKey, LOCK)} ${sign(BOB.privKey, LOCK)}`, LOCK);
    expect(r).toEqual({ ok: true });
  });

  it('all-empty signatures with a false result push false and continue', () => {
    expect(run('OP_0 OP_0 OP_0', LOCK)).toEqual({ ok: true });
  });

  it('one non-empty bad signature (wrong key, other empty) ABORTS', () => {
    // dave is not one of the three keys: his signature never verifies.
    const r = run(`OP_0 OP_0 ${sign(DAVE.privKey, LOCK)}`, LOCK);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(NULLFAIL);
    expect(r.error).toMatch(/OP_CHECKMULTISIG/);
  });

  it('a valid signature in an insufficient set ABORTS (any declared sig non-empty)', () => {
    const r = run(`OP_0 ${sign(ALICE.privKey, LOCK)} OP_0`, LOCK);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(NULLFAIL);
  });

  it('OP_CHECKMULTISIGVERIFY with a bad signature still rejects', () => {
    const lock = `OP_2 ${KEYS} OP_3 OP_CHECKMULTISIGVERIFY OP_1`;
    const r = run(`OP_0 ${sign(DAVE.privKey, lock)} OP_0`, lock);
    expect(r.ok).toBe(false);
  });
});

describe('F-0148: runStatelessSigned rejects an OR-style checkSig spent with a wrong-key sig', () => {
  const SOURCE = `
import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class EitherBranch extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig, x: bigint) {
    if (checkSig(sig, this.pk)) {
      assert(x > 0n);
    } else {
      assert(x > 0n);
    }
  }
}
`;
  const base = {
    source: SOURCE,
    fileName: 'EitherBranch.runar.ts',
    method: 'unlock',
    constructorArgs: { pk: ALICE.pubKey },
  };

  it('wrong-key (non-empty) signature: script aborts under NULLFAIL', () => {
    const r = runStatelessSigned({ ...base, args: [{ signWith: 'bob' }, 1n] });
    expect(r.reachedEngine).toBe(true);
    expect(r.vmAccepted).toBe(false);
    expect(r.vmError).toMatch(NULLFAIL);
  });

  it('right-key signature is still accepted', () => {
    const r = runStatelessSigned({ ...base, args: [{ signWith: 'alice' }, 1n] });
    expect(r.vmError).toBeUndefined();
    expect(r.vmAccepted).toBe(true);
  });
});
