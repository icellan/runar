/**
 * F-0052 (CL-BUG-056, AG-BUG-024) — `computeStateOutput` /
 * `computeStateOutputHash` must not append the 0x6a separator when the
 * contract has no mutable property.
 *
 * A StatefulSmartContract with zero mutable properties has no state section:
 * the SDKs deploy the bare code part (pinned by
 * `conformance/sdk-output/tests/all-readonly-cleanstack`), and the code-part
 * authentication (clause 8a) pins `SIZE(rest) == 0`. `lowerAddOutput` already
 * skipped the separator in that case (R-010), but the two continuation
 * builders did not: they always emitted `<6a> OP_CAT` before the (empty) state
 * bytes. The continuation the script demanded was then `codePart || 6a`, an
 * output the next spend's clause 8a refuses, while the honest continuation
 * (`codePart`, the script the contract was deployed as) was refused outright.
 *
 * Reachability: only through the `--ir` front door (and `compileFromANF`). On
 * the source path a zero-mutable contract that builds a continuation gets the
 * hidden mutable `_spentOutpointHash` field, so
 * the separator is correct there; a source call to either builtin is refused
 * by every typechecker (N-459). `computeStateOutputHash` is never emitted by
 * any frontend.
 *
 * The IR is derived, not hand-written: the has-state twin `F52Twin` (one
 * mutable `count`, a mutate-only method) is compiled from source, then its
 * property is made readonly and the state write and the deserialization are
 * removed. The twin is also the harness's positive control.
 *
 * What this proves (TS tier, real `@bsv/sdk` Spend):
 *   - the zero-mutable program's lowered ops contain no 0x6a push, for both
 *     builders;
 *   - a hand-built spend whose continuation is the deployed script (the
 *     honest output) is ACCEPTED, and one whose continuation is
 *     `deployed || 6a` (what the pre-fix script demanded) is REJECTED, for
 *     both builders;
 *   - the same hand-built harness accepts the has-state twin's honest
 *     continuation `codePart || 6a || state`, so a rejection above is not the
 *     harness rejecting everything.
 * What this does NOT prove: anything about the other six tiers beyond what
 * `conformance/negatives/f0052-zero-mutable-continuation-parity.test.ts`
 * checks (byte equality with these TS bytes); that any SDK can drive such a
 * spend (none can: with empty `stateFields` the SDKs treat the contract as
 * non-continuing and supply neither `_codePart` nor `_newAmount`); the
 * multi-output (`add_output`) path, which R-010 already covers.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { compile, compileFromANF, lowerToStack } from 'runar-compiler';
import type { ANFProgram } from 'runar-compiler';
import { computeOpPushTxPreimage, encodePushData, encodeScriptNumber, serializeState } from 'runar-sdk';
import { LockingScript, Transaction, UnlockingScript } from '@bsv/sdk';
import { validateContractInput } from '../oracle/real-crypto-execution.js';
import { F52_TWIN_SOURCE, zeroMutableIr } from './helpers/f0052-zero-mutable-ir.js';

const SIGHASH_SINGLE_FORKID = 0x43;
const DEPLOY_SATS = 10_000;
const COUNT = 5n;

function twinAnf(): ANFProgram {
  const r = compile(F52_TWIN_SOURCE, { fileName: 'F52Twin.runar.ts', disableConstantFolding: true });
  expect(r.diagnostics.filter((d) => d.severity === 'error').map((d) => d.message)).toEqual([]);
  return r.anf!;
}

function builderFuncs(p: ANFProgram): string[] {
  const m = p.methods.find((x) => x.name === 'step')!;
  return m.body.filter((b) => b.value.kind === 'call').map((b) => (b.value as { func: string }).func);
}

/** Lowered ops of `step` contain a push of exactly [0x6a]. */
function pushes6a(p: ANFProgram): boolean {
  const stack = lowerToStack(p);
  const ops = JSON.stringify(stack.methods.find((m) => m.name === 'step')!.ops, (_k, v) =>
    v instanceof Uint8Array ? `bytes:${Buffer.from(v).toString('hex')}` : typeof v === 'bigint' ? `${v}` : v);
  return ops.includes('"bytes:6a"');
}

function sourceTxOf(lockingHex: string): Transaction {
  const sourceTx = new Transaction();
  sourceTx.addInput({
    sourceTXID: '11'.repeat(32),
    sourceOutputIndex: 0,
    unlockingScript: UnlockingScript.fromHex('00'),
    sequence: 0xffffffff,
  });
  sourceTx.addOutput({ lockingScript: LockingScript.fromHex(lockingHex), satoshis: DEPLOY_SATS });
  return sourceTx;
}

/**
 * Deploy `lockingHex`, then spend it with the given continuation output on the
 * real Spend engine. Witness layout as the TS SDK builds it for a stateful
 * SINGLE-mode method: `_codePart, x, _newAmount, txPreimage`.
 */
function spend(lockingHex: string, codePartHex: string, continuationHex: string): boolean {
  const sourceTx = sourceTxOf(lockingHex);
  const tx = new Transaction();
  tx.addInput({
    sourceTransaction: sourceTx,
    sourceTXID: sourceTx.id('hex'),
    sourceOutputIndex: 0,
    unlockingScript: UnlockingScript.fromHex(''),
    sequence: 0xffffffff,
  });
  tx.addOutput({ lockingScript: LockingScript.fromHex(continuationHex), satoshis: DEPLOY_SATS });

  // The emitter places the single OP_CODESEPARATOR at byte 1 (R-010).
  expect(lockingHex.slice(0, 4)).toBe('61ab');
  const { preimageHex } = computeOpPushTxPreimage(tx, 0, lockingHex, DEPLOY_SATS, 1, SIGHASH_SINGLE_FORKID);
  const unlock =
    encodePushData(codePartHex) +
    encodeScriptNumber(1n) + // x (encodeScriptNumber returns a minimal push)
    encodeScriptNumber(BigInt(DEPLOY_SATS)) + // _newAmount = the input value
    encodePushData(preimageHex);
  tx.inputs[0]!.unlockingScript = UnlockingScript.fromHex(unlock);
  try {
    return validateContractInput(tx, 0, sourceTx, 0);
  } catch {
    return false;
  }
}

describe('F-0052: zero-mutable continuation builders emit no 0x6a', () => {
  const twin = twinAnf();

  it('anti-vacuity: the derived programs have no mutable property and call the builder', () => {
    expect(twin.properties.filter((p) => !p.readonly).map((p) => p.name)).toEqual(['count', '_spentOutpointHash']);
    expect(builderFuncs(twin)).toContain('computeStateOutput');
    for (const hash of [false, true]) {
      const zm = zeroMutableIr(twin, hash);
      expect(zm.properties.filter((p) => !p.readonly)).toEqual([]);
      expect(builderFuncs(zm)).toContain(hash ? 'computeStateOutputHash' : 'computeStateOutput');
      expect(builderFuncs(zm)).not.toContain(hash ? 'computeStateOutput' : 'computeStateOutputHash');
    }
  });

  it('positive control: the has-state twin still separates its state with 0x6a and spends', () => {
    expect(pushes6a(twin)).toBe(true);
    const r = compile(F52_TWIN_SOURCE, { fileName: 'F52Twin.runar.ts', disableConstantFolding: true });
    // The SDK's deploy: code part (no constructor slot for a mutable field)
    // then `6a || state`. The method adds 0 to count, so the honest
    // continuation is the deployed script with the spent outpoint in its last field.
    const codePart = compileFromANF(twin).scriptHex;
    expect(r.artifact!.script).toBe(codePart);
    const stateWith = (h: string) => serializeState(r.artifact!.stateFields!, { count: COUNT, _spentOutpointHash: h });
    const deployed = `${codePart}6a${stateWith('00'.repeat(32))}`;
    const outpoint = Buffer.concat([Buffer.from(sourceTxOf(deployed).id('hex'), 'hex').reverse(), Buffer.alloc(4)]);
    const state = stateWith(createHash('sha256').update(outpoint).digest('hex'));
    expect(spend(deployed, codePart, `${codePart}6a${state}`)).toBe(true);
    // Near miss: the same continuation without its separator is refused.
    expect(spend(deployed, codePart, codePart + state)).toBe(false);
  });

  for (const hash of [false, true]) {
    const label = hash ? 'computeStateOutputHash' : 'computeStateOutput';

    it(`${label}: no 0x6a push in the lowered ops`, () => {
      expect(pushes6a(zeroMutableIr(twin, hash))).toBe(false);
    });

    it(`${label}: the deployed script is the continuation; deployed || 6a is refused`, () => {
      const { scriptHex } = compileFromANF(zeroMutableIr(twin, hash), { constructorArgs: { count: COUNT } });
      expect(spend(scriptHex, scriptHex, scriptHex)).toBe(true);
      expect(spend(scriptHex, scriptHex, scriptHex + '6a')).toBe(false);
    });
  }
});
