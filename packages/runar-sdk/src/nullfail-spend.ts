/**
 * F-0148: a `Spend` that applies the NULLFAIL rule (BIP 146).
 *
 * Under NULLFAIL, an `OP_CHECKSIG` / `OP_CHECKMULTISIG` whose verification
 * FAILS must have been handed only EMPTY signatures; a failing check with any
 * non-empty signature aborts the script instead of pushing false. The repo's
 * regtest node runs with `acceptnonstdtxn=0` precisely so that NULLFAIL is
 * enforced at mempool acceptance, as mainnet ARC broadcasters do
 * (`integration/regtest.sh`, issues #42/#44), and `integration/ts/
 * nullfail-multimethod.test.ts` records the node's rejection ("Signature must
 * be zero for failed CHECK(MULTI)SIG operation"). It is a standardness
 * (relay) rule on BSV, not a block-validity rule — the same bar as the
 * clean-stack / push-only / NULLDUMMY rules the strict `Spend` already applies.
 *
 * `@bsv/sdk` (4.0.1) implements NULLFAIL only behind an EXPLICIT
 * `verifyFlags` set containing `'NULLFAIL'`. Every `Spend` this repo builds
 * passes no `verifyFlags`, so the rule is off and a non-empty signature that
 * does not verify just pushes false: a multi-branch contract
 * (`if (checkSig(sig, pk)) ... else ...`) that a node refuses to relay was
 * reported accepted. Passing `verifyFlags` is NOT a fix: once any flag is
 * explicit, every other strict-mode gate (clean stack, push-only, low-S,
 * minimal data, NULLDUMMY, Genesis/Chronicle) switches to flag lookup and
 * would silently turn off unless re-listed.
 *
 * Instead this subclass wraps `step()` — which `Spend.validate()` drives once
 * per opcode through `this.step()` — and checks the outcome of every
 * EXECUTED non-VERIFY `OP_CHECKSIG` / `OP_CHECKMULTISIG`: if the result
 * pushed is false and any signature argument was non-empty, the script fails.
 * The VERIFY variants already abort on any failing check. The rule mirrors
 * upstream's own flagged implementation: for CHECKMULTISIG it is "any of the
 * declared signatures non-empty", so a valid signature in an insufficient set
 * aborts too. An all-empty failing check still pushes false.
 *
 * Applied only under the strict (version 1, not `isRelaxed`) rule set, like
 * the other malleability rules; a relaxed `Spend` is unchanged.
 *
 * Caveat: if an `@bsv/sdk` script-verification backend is registered,
 * `Spend.validate()` hands it a plain `Spend` snapshot and this override is
 * not consulted. The repo registers none.
 */
import { Spend, ScriptEvaluationError } from '@bsv/sdk';

type SpendParams = ConstructorParameters<typeof Spend>[0];

const OP_CHECKSIG = 0xac;
const OP_CHECKMULTISIG = 0xae;

/** Minimal script-number decode (little-endian sign-magnitude), or null. */
function decodeSmallScriptNum(bytes: number[] | undefined): number | null {
  if (bytes === undefined || bytes.length > 4) return null;
  if (bytes.length === 0) return 0;
  let v = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = i === bytes.length - 1 ? bytes[i]! & 0x7f : bytes[i]!;
    v += b * 2 ** (8 * i);
  }
  return (bytes[bytes.length - 1]! & 0x80) !== 0 ? -v : v;
}

export class NullFailSpend extends Spend {
  constructor(params: SpendParams) {
    super(params);
  }

  override step(): boolean {
    const pending = this.pendingSignatureCheck();
    const progressed = super.step();
    if (pending !== null && progressed) {
      const top = this.stack[this.stack.length - 1];
      if (top !== undefined && top.length === 0 && pending.anyNonEmptySig) {
        const name = pending.op === OP_CHECKSIG ? 'OP_CHECKSIG' : 'OP_CHECKMULTISIG';
        throw new ScriptEvaluationError({
          message: `${name} requires failing signatures to be empty (NULLFAIL).`,
          txid: this.sourceTXID,
          outputIndex: this.sourceOutputIndex,
          context: this.context,
          programCounter: this.programCounter,
          stackState: this.stack,
          altStackState: this.altStack,
          ifStackState: this.ifStack,
          stackMem: this.stackMem,
          altStackMem: this.altStackMem,
        });
      }
    }
    return progressed;
  }

  /**
   * If the opcode `super.step()` is about to EXECUTE is OP_CHECKSIG or
   * OP_CHECKMULTISIG under the strict rule set, whether any of its signature
   * operands is non-empty. Mirrors the unlocking-to-locking context switch in
   * `Spend.step()`'s prologue (which also resets the conditional state).
   */
  private pendingSignatureCheck(): { op: number; anyNonEmptySig: boolean } | null {
    if (this.isRelaxedOverride || this.transactionVersion > 1) return null;
    let script = this.context === 'UnlockingScript' ? this.unlockingScript : this.lockingScript;
    let pc = this.programCounter;
    let executing = !this.returningFromConditional && !this.ifStack.includes(false);
    if (this.context === 'UnlockingScript' && pc >= script.chunks.length) {
      script = this.lockingScript;
      pc = 0;
      executing = true;
    }
    const op = script.chunks[pc]?.op;
    if (!executing || (op !== OP_CHECKSIG && op !== OP_CHECKMULTISIG)) return null;

    const s = this.stack;
    const t = s.length - 1;
    if (op === OP_CHECKSIG) {
      const sig = s[t - 1];
      return sig === undefined ? null : { op, anyNonEmptySig: sig.length > 0 };
    }
    // OP_CHECKMULTISIG: [dummy] sig_1..sig_m <m> pk_1..pk_n <n>
    const nKeys = decodeSmallScriptNum(s[t]);
    if (nKeys === null || nKeys < 0) return null;
    const nSigs = decodeSmallScriptNum(s[t - 1 - nKeys]);
    if (nSigs === null || nSigs < 0) return null;
    let anyNonEmptySig = false;
    for (let k = 0; k < nSigs; k++) {
      const sig = s[t - 2 - nKeys - k];
      if (sig === undefined) return null;
      if (sig.length > 0) anyNonEmptySig = true;
    }
    return { op, anyNonEmptySig };
  }
}
