/**
 * F-0712: the SDK ANF interpreter computes `verifyWOTS` for real.
 *
 * Before this change `evalCall` had no `verifyWOTS` arm, so the builtin
 * reached the A-3 refusal ("does not model the builtin 'verifyWOTS'") and
 * `RunarContract.call` refused every stateful method that verifies a WOTS+
 * signature (NEW-006 fails closed), even when the caller passed an explicit
 * `newState`. The refusal text also told the caller to pass `newState`, which
 * `call()` ignores on that path.
 *
 * The verdict the interpreter must reproduce is the compiled script's
 * (`wots-codegen.ts`):
 *   - the 64-byte key is split at 32 (OP_SPLIT): a key shorter than 32 bytes
 *     ABORTS the script;
 *   - the signature must be exactly 67 * 32 = 2144 bytes (R-135 OP_SIZE /
 *     OP_EQUALVERIFY): any other length ABORTS the script;
 *   - otherwise the result is OP_EQUAL of the recomputed root against
 *     pk[32..], a plain boolean (false for a key longer or shorter than 64
 *     but at least 32 bytes).
 *
 * ORACLE. The expected verdict is never computed with the code under test.
 * Signatures come from runar-testing's reference signer (`wotsSign`), and
 * each vector's verdict is measured by spending the COMPILED `verifyWOTS`
 * script on @bsv/sdk's Spend (`ScriptExecutionContract`): a contract that
 * asserts `verifyWOTS(..) === expected` is run with expected = true and with
 * expected = false; whichever succeeds is the verdict, and neither succeeding
 * means the script aborted.
 *
 * Proves: for a valid signature, a one-bit-flipped signature, a truncated
 * signature, a wrong public key and a too-short public key, the interpreter
 * returns exactly the compiled script's verdict (true / false / abort); a
 * stateful WOTS method (`StatefulWOTSGate.advance`) can be called through
 * `RunarContract.call` against MockProvider with and without `newState`, the
 * continuation carries count = 1 and the spend validates on Spend; a forged
 * signature makes the call fail (MockProvider's Spend validation rejects the
 * broadcast) and a truncated one is refused before broadcast; strict mode
 * fails `assert(verifyWOTS(..))` on a forged signature; and the generic
 * refusal no longer advises passing `newState`.
 * Does not prove: other SDK tiers (their own tests), or anything about
 * verifyWOTSPlus / SLH-DSA, which stay unmodelled here.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ANFProgram, RunarArtifact } from 'runar-ir-schema';
import { compile } from 'runar-compiler';
import { ScriptExecutionContract, wotsKeygen, wotsSign } from 'runar-testing';
import { Spend, LockingScript, Transaction } from '@bsv/sdk';
import { computeNewStateAndDataOutputs, executeStrict, AssertionFailureError } from '../anf-interpreter.js';
import { RunarContract } from '../contract.js';
import { MockProvider } from '../providers/mock.js';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const GATE_PATH = join(__dirname, '../../../../examples/ts/stateful-wots-gate/StatefulWOTSGate.runar.ts');

const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex');

// Deterministic keys (seeded), so the vectors are reproducible.
const seedA = new Uint8Array(32).fill(0x11);
const pubSeedA = new Uint8Array(32).fill(0x22);
const KEY_A = wotsKeygen(seedA, pubSeedA);
const KEY_B = wotsKeygen(new Uint8Array(32).fill(0x33), new Uint8Array(32).fill(0x44));

const MSG = new TextEncoder().encode('F-0712 verifyWOTS interpreter verdict');
const SIG = wotsSign(MSG, KEY_A.sk, pubSeedA);
const FLIPPED = (() => {
  const s = new Uint8Array(SIG);
  s[100] = s[100]! ^ 0x01;
  return s;
})();

type Verdict = true | false | 'abort';
const VECTORS: Array<{ name: string; sig: Uint8Array; pk: Uint8Array; expected: Verdict }> = [
  { name: 'valid signature', sig: SIG, pk: KEY_A.pk, expected: true },
  { name: 'one-bit-flipped signature', sig: FLIPPED, pk: KEY_A.pk, expected: false },
  { name: 'truncated signature (2143 bytes)', sig: SIG.slice(0, SIG.length - 1), pk: KEY_A.pk, expected: 'abort' },
  { name: 'signature with one extra byte', sig: new Uint8Array([...SIG, 0x00]), pk: KEY_A.pk, expected: 'abort' },
  { name: 'wrong public key', sig: SIG, pk: KEY_B.pk, expected: false },
  { name: 'public key shorter than the 32-byte split', sig: SIG, pk: KEY_A.pk.slice(0, 16), expected: 'abort' },
];

// --- Oracle: the compiled verifyWOTS script on @bsv/sdk Spend. -------------
const ORACLE_SOURCE = `
class WotsVerdict extends SmartContract {
  readonly tag: bigint;
  constructor(tag: bigint) {
    super(tag);
    this.tag = tag;
  }
  public check(msg: ByteString, sig: ByteString, pk: ByteString, expected: boolean) {
    assert(verifyWOTS(msg, sig, pk) === expected);
  }
}
`;
const oracle = ScriptExecutionContract.fromSource(ORACLE_SOURCE, { tag: 1n });

function scriptVerdict(msg: Uint8Array, sig: Uint8Array, pk: Uint8Array): Verdict {
  const args = (e: boolean) => [hex(msg), hex(sig), hex(pk), e];
  const asTrue = oracle.execute('check', args(true)).success;
  const asFalse = oracle.execute('check', args(false)).success;
  if (asTrue && asFalse) throw new Error('oracle inconsistent: both verdicts succeeded');
  if (asTrue) return true;
  if (asFalse) return false;
  return 'abort';
}

// --- Code under test: the SDK ANF interpreter. -----------------------------
function probeProgram(tail: unknown[] = [{ name: 'u', value: { kind: 'update_prop', name: 'ok', value: 'v' } }]): ANFProgram {
  return {
    contractName: 'WotsProbe',
    properties: [{ name: 'ok', type: 'boolean', readonly: false }],
    methods: [
      {
        name: 'm',
        isPublic: true,
        params: [
          { name: 'msg', type: 'ByteString' },
          { name: 'sig', type: 'ByteString' },
          { name: 'pk', type: 'ByteString' },
        ],
        body: [
          { name: 'a', value: { kind: 'load_param', name: 'msg' } },
          { name: 'b', value: { kind: 'load_param', name: 'sig' } },
          { name: 'c', value: { kind: 'load_param', name: 'pk' } },
          { name: 'v', value: { kind: 'call', func: 'verifyWOTS', args: ['a', 'b', 'c'] } },
          ...tail,
        ],
      },
    ],
  } as unknown as ANFProgram;
}

function interpreterVerdict(msg: Uint8Array, sig: Uint8Array, pk: Uint8Array): Verdict | { threw: string } {
  try {
    const r = computeNewStateAndDataOutputs(probeProgram(), 'm', { ok: false }, {
      msg: hex(msg),
      sig: hex(sig),
      pk: hex(pk),
    });
    return r.state.ok as boolean;
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    // A refusal is not an abort verdict: only the script-abort diagnostics count.
    if (/verifyWOTS: .*the script aborts/.test(message)) return 'abort';
    return { threw: message };
  }
}

describe('F-0712: SDK ANF interpreter verifyWOTS verdict equals the compiled script', () => {
  for (const v of VECTORS) {
    it(`${v.name}: script says ${String(v.expected)}, interpreter agrees`, () => {
      // The oracle is pinned too, so a change to the codegen cannot silently
      // move both sides together.
      expect(scriptVerdict(MSG, v.sig, v.pk)).toBe(v.expected);
      expect(interpreterVerdict(MSG, v.sig, v.pk)).toBe(v.expected);
    });
  }

  it('a valid signature over a different message is false, as on chain', () => {
    const other = new TextEncoder().encode('another message');
    expect(scriptVerdict(other, SIG, KEY_A.pk)).toBe(false);
    expect(interpreterVerdict(other, SIG, KEY_A.pk)).toBe(false);
  });

  it('strict mode: assert(verifyWOTS(..)) passes on the real signature and fails on a forged one', () => {
    const tail = [{ name: 'x', value: { kind: 'assert', value: 'v' } }];
    const strict = (sig: Uint8Array) =>
      executeStrict(probeProgram(tail), 'm', { ok: false }, { msg: hex(MSG), sig: hex(sig), pk: hex(KEY_A.pk) });
    expect(() => strict(SIG)).not.toThrow();
    expect(() => strict(FLIPPED)).toThrow(AssertionFailureError);
  });

  it('the generic unmodelled-builtin refusal no longer advises passing newState', () => {
    let message = '';
    try {
      computeNewStateAndDataOutputs(
        { ...probeProgram(), methods: [{ ...probeProgram().methods[0]!, body: [
          { name: 'v', value: { kind: 'call', func: 'ecOnCurve', args: [] } },
          { name: 'u', value: { kind: 'update_prop', name: 'ok', value: 'v' } },
        ] }] } as unknown as ANFProgram,
        'm', { ok: false }, {},
      );
    } catch (e) {
      message = e instanceof Error ? e.message : String(e);
    }
    expect(message).toMatch(/does not model the builtin 'ecOnCurve'/);
    // It used to read "Pass an explicit `newState` to `call()` if you know the
    // post-state", which does not help: call() refuses regardless.
    expect(message).not.toMatch(/Pass an explicit `newState`/);
    expect(message).toMatch(/refuses such a method even when an explicit `newState` is passed/);
  });
});

// --- End to end: RunarContract.call on the StatefulWOTSGate example. -------
const SIGNER_KEY = '1'.repeat(63) + '7';

function gateArtifact(): RunarArtifact {
  const result = compile(readFileSync(GATE_PATH, 'utf8'), { fileName: 'StatefulWOTSGate.runar.ts' });
  if (!result.artifact) {
    throw new Error(`compile failed: ${(result.diagnostics || []).map((d: { message: string }) => d.message).join('; ')}`);
  }
  return result.artifact;
}

function validateSpend(tx: Transaction, sourceTx: Transaction): boolean {
  const input = tx.inputs[0]!;
  const sourceOutput = sourceTx.outputs[input.sourceOutputIndex]!;
  const spend = new Spend({
    sourceTXID: input.sourceTXID!,
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: sourceOutput.satoshis!,
    lockingScript: LockingScript.fromHex(sourceOutput.lockingScript.toHex()),
    transactionVersion: tx.version,
    otherInputs: tx.inputs.slice(1).map((inp, idx) => ({
      inputIndex: idx + 1,
      sourceOutputIndex: inp.sourceOutputIndex,
      sourceTXID: inp.sourceTXID!,
      sequence: inp.sequence,
      unlockingScript: undefined as never,
      sourceSatoshis: 0,
      lockingScript: LockingScript.fromHex(''),
    })),
    outputs: tx.outputs.map((o) => ({ lockingScript: o.lockingScript, satoshis: o.satoshis ?? 0 })),
    unlockingScript: input.unlockingScript!,
    inputIndex: 0,
    inputSequence: input.sequence ?? 0xffffffff,
    lockTime: tx.lockTime,
  });
  return spend.validate();
}

async function deployGate(): Promise<{ contract: RunarContract; provider: MockProvider }> {
  const signer = new LocalSigner(SIGNER_KEY);
  const provider = new MockProvider();
  provider.addUtxo(await signer.getAddress(), {
    txid: 'ee'.repeat(32),
    outputIndex: 0,
    satoshis: 1_000_000,
    script: buildP2PKHScript(await signer.getPublicKey()),
  });
  const contract = new RunarContract(gateArtifact(), [0n]);
  contract.connect(provider, signer);
  await contract.deploy({ satoshis: 50_000 });
  return { contract, provider };
}

describe('F-0712: RunarContract.call on a stateful verifyWOTS method', () => {
  const gateArgs = (sig: Uint8Array) => [hex(MSG), hex(sig), hex(KEY_A.pk)];

  it('advance with a real signature succeeds; the continuation carries count = 1 and validates', async () => {
    const { contract, provider } = await deployGate();
    await contract.call('advance', gateArgs(SIG));
    expect(contract.state.count).toBe(1n);
    const [deployHex, callHex] = provider.getBroadcastedTxs();
    expect(validateSpend(Transaction.fromHex(callHex!), Transaction.fromHex(deployHex!))).toBe(true);
  }, 60_000);

  it('advance with an explicit newState also succeeds', async () => {
    const { contract, provider } = await deployGate();
    await contract.call('advance', gateArgs(SIG), { newState: { count: 1n } });
    expect(contract.state.count).toBe(1n);
    const [deployHex, callHex] = provider.getBroadcastedTxs();
    expect(validateSpend(Transaction.fromHex(callHex!), Transaction.fromHex(deployHex!))).toBe(true);
  }, 60_000);

  it('advance with a forged (bit-flipped) signature fails the call, as the script does', async () => {
    const { contract, provider } = await deployGate();
    // Lenient call() skips asserts, so the interpreter answers false and
    // carries on; the rejection comes from MockProvider's Spend validation of
    // the broadcast, which runs the real script.
    await expect(contract.call('advance', gateArgs(FLIPPED))).rejects.toThrow(
      /MockProvider: refusing to broadcast invalid transaction \(C8\): input 0: Script evaluation error/,
    );
    expect(provider.getBroadcastedTxs()).toHaveLength(1); // only the deploy
  }, 60_000);

  it('advance with a truncated signature is refused before broadcast, naming the script abort', async () => {
    const { contract, provider } = await deployGate();
    await expect(contract.call('advance', gateArgs(SIG.slice(0, 2143)))).rejects.toThrow(
      /verifyWOTS: .*the script aborts/,
    );
    expect(provider.getBroadcastedTxs()).toHaveLength(1);
  }, 60_000);
});
