/**
 * `Sig` and `SigHashPreimage` state fields are push-data-framed variable-length
 * state — exactly like `ByteString` — on BOTH the write and the read side.
 *
 * Three separate defects converged on the same type list:
 *
 *  1. WRITE != READ inside one script. `lowerAddOutput` /
 *     `lowerComputeStateBytes` tested the literal string `'ByteString'` before
 *     emitting `emitPushDataEncode`, while the reader
 *     (`lowerDeserializeState`) push-data-DECODES every variable-length type.
 *     A mutating method therefore wrote the continuation state RAW and the
 *     next spend's reader took the DER `0x30` byte as a length-48 push. Deploy
 *     succeeded, the first spend succeeded, and the UTXO that spend created
 *     was unspendable — fund loss.
 *
 *  2. `computeUsesCodePart` filtered mutable properties on `'ByteString'`
 *     alone, so for a TERMINAL method reading a mutable `Sig` field
 *     `usesCodePart` stayed false, `lowerDeserializeState` hit its
 *     `!stackMap.has('_codePart')` shortcut and pushed NO mutable property, and
 *     every `load_prop` fell through to the DEPLOY-TIME constructor
 *     placeholder. (Fixed for the Rust tier only in bc6cf19a / R-015.)
 *
 *  3. TypeScript could not compile such a contract at all —
 *     `lowerDeserializeState`'s size table had no `Sig` / `SigHashPreimage`
 *     case and threw `deserialize_state: unsupported type`, while
 *     `02-validate.ts` explicitly permits both as state-property types. A
 *     1-vs-6 frontend-parity break.
 *
 * The target encoding is settled by the deploy-time writer: all seven SDKs'
 * `encodeStateValue` (packages/runar-sdk/src/state.ts and peers) enumerate the
 * fixed-size types (PubKey, Addr, Ripemd160, Sha256, Point, P256Point,
 * P384Point) and push-data-frame everything else, so `Sig` and
 * `SigHashPreimage` carry a length prefix that only the variable-length read
 * path can decode.
 *
 * The lock used throughout: a `Sig` (or `SigHashPreimage`) state field must
 * lower BYTE-IDENTICALLY to the same contract with a `ByteString` field — that
 * path was already correct, so the assertion discriminates between the two
 * lowerings rather than restating something true of every contract. `RabinSig`
 * and `RabinPubKey` are the negative controls: bigint aliases stored as a
 * fixed 8-byte NUM2BIN word, which must NOT join the variable-length set.
 *
 * Executed (rather than merely lowered) coverage of the same fix lives in
 * `packages/runar-testing/src/__tests__/sig-state-varlen-vm.test.ts`, which
 * deploys and spends these contracts on the real `@bsv/sdk` Script VM.
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { parse } from '../passes/01-parse.js';
import { lowerToANF } from '../passes/04-anf-lower.js';
import { lowerToStack } from '../passes/05-stack-lower.js';
import { compile, compileFromANF, optimizeEC } from '../index.js';
import { optimizeStackIR } from '../optimizer/peephole.js';
import { emit } from '../passes/06-emit.js';
import type { StackProgram } from '../ir/index.js';

/** Mutating method — drives the state-continuation WRITE path (defect 1). */
function mutatingSource(propType: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';
class VarLenStateWrite extends StatefulSmartContract {
  tag: ${propType};
  constructor(tag: ${propType}) { super(tag); this.tag = tag; }
  public update(next: ${propType}) { this.tag = next; }
}`;
}

/**
 * The same WRITE path, with the field rewritten from itself instead of from a
 * parameter. A public `SigHashPreimage` parameter must reach `checkPreimage`
 * on every path (GK-GAP-010), which the `ByteString` control could not mirror,
 * so the `SigHashPreimage` rows compare this shape on both sides.
 */
function selfMutatingSource(propType: string): string {
  return `import { StatefulSmartContract } from 'runar-lang';
class VarLenStateWrite extends StatefulSmartContract {
  tag: ${propType};
  constructor(tag: ${propType}) { super(tag); this.tag = tag; }
  public update() { this.tag = this.tag; }
}`;
}

/** The write shape a variable-length type is compared on (see above). */
const writeSourceFor = (t: string) => (t === 'SigHashPreimage' ? selfMutatingSource : mutatingSource);

/** Terminal method reading the field — drives `computeUsesCodePart` (defect 2). */
function terminalSource(propType: string): string {
  return `import { StatefulSmartContract, assert, len } from 'runar-lang';
class VarLenStateRead extends StatefulSmartContract {
  tag: ${propType};
  constructor(tag: ${propType}) { super(tag); this.tag = tag; }
  public check(expected: bigint) { assert(len(this.tag) === expected); }
}`;
}

/** Terminal read that compares the field against a same-typed parameter. */
function terminalSameTypeSource(propType: string): string {
  return `import { StatefulSmartContract, assert } from 'runar-lang';
class VarLenStateRead extends StatefulSmartContract {
  tag: ${propType};
  constructor(tag: ${propType}) { super(tag); this.tag = tag; }
  public check(expected: ${propType}) { assert(this.tag === expected); }
}`;
}

function compileToStack(source: string): StackProgram {
  const parsed = parse(source);
  if (!parsed.contract) {
    throw new Error(`parse failed: ${parsed.errors.map(e => e.message).join('; ')}`);
  }
  return lowerToStack(lowerToANF(parsed.contract));
}

function hexOf(source: string, fileName: string): string {
  const result = compile(source, { fileName, disableConstantFolding: true });
  if (!result.success || typeof result.scriptHex !== 'string') {
    throw new Error(`compile failed: ${result.diagnostics.map(d => d.message).join('; ')}`);
  }
  return result.scriptHex.toLowerCase();
}

function abiUsesCodePart(source: string, fileName: string, method: string): boolean {
  const result = compile(source, { fileName, disableConstantFolding: true });
  if (!result.success || !result.artifact) {
    throw new Error(`compile failed: ${result.diagnostics.map(d => d.message).join('; ')}`);
  }
  const entry = result.artifact.abi.methods.find(m => m.name === method);
  if (!entry) throw new Error(`method '${method}' missing from the ABI`);
  return entry.usesCodePart === true;
}

/**
 * D9: no property may hold a SigHashPreimage, so `compile()` refuses every
 * SigHashPreimage source below at validate, and D15 makes every IR loader
 * (`--ir` / compileFromANF) refuse it too. The state-framing codegen for the
 * type is still shared by the backends, so the SigHashPreimage rows drive the
 * same pipeline compileFromANF runs BELOW its loader (EC optimize ->
 * stack-lower -> peephole -> emit) on both sides of each equality, and
 * separately assert the loader refuses them with the D9 text.
 */
function belowLoaderHexOf(source: string): string {
  const parsed = parse(source);
  if (!parsed.contract) throw new Error(`parse failed: ${parsed.errors.map(e => e.message).join('; ')}`);
  const stack = lowerToStack(optimizeEC(lowerToANF(parsed.contract)));
  for (const m of stack.methods) m.ops = optimizeStackIR(m.ops);
  return emit(stack).scriptHex.toLowerCase();
}
function irRefusalOf(source: string): string {
  const parsed = parse(source);
  if (!parsed.contract) throw new Error(`parse failed: ${parsed.errors.map(e => e.message).join('; ')}`);
  try {
    compileFromANF(lowerToANF(parsed.contract), { disableConstantFolding: true });
  } catch (e) {
    return (e as Error).message;
  }
  return '<accepted>';
}
const hexFor = (t: string, fileName: string) => (src: string) =>
  t === 'SigHashPreimage' ? belowLoaderHexOf(src) : hexOf(src, fileName);
const D9_REFUSAL = "property 'tag' cannot hold a SigHashPreimage";

const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

const VAR_LEN_TYPES = ['Sig', 'SigHashPreimage'] as const;

const WRITE_FILE = 'VarLenStateWrite.runar.ts';
const READ_FILE = 'VarLenStateRead.runar.ts';

describe('Sig / SigHashPreimage are push-data-framed variable-length state', () => {
  // -------------------------------------------------------------------------
  // Defect 3 — the TS tier could not lower these contracts at all.
  // -------------------------------------------------------------------------
  describe('defect 3: the TypeScript tier lowers them (frontend parity)', () => {
    for (const t of VAR_LEN_TYPES) {
      it(`lowers a mutating method on a ${t} state field`, () => {
        expect(() => compileToStack(writeSourceFor(t)(t))).not.toThrow();
      });

      it(`lowers a terminal read of a ${t} state field`, () => {
        expect(() => compileToStack(terminalSource(t))).not.toThrow();
      });

      if (t === 'SigHashPreimage') {
        it('refuses a SigHashPreimage state field at compile (D9)', () => {
          for (const src of [writeSourceFor(t)(t), terminalSource(t)]) {
            const r = compile(src, { fileName: WRITE_FILE, disableConstantFolding: true });
            expect(r.success).toBe(false);
            expect(r.diagnostics.map(d => d.message).join('\n')).toContain(D9_REFUSAL);
            // D15: the IR path refuses it as well.
            expect(irRefusalOf(src)).toContain(D9_REFUSAL);
          }
        });
      } else {
        it(`compiles a ${t} state field end-to-end to script hex`, () => {
          expect(() => hexOf(writeSourceFor(t)(t), WRITE_FILE)).not.toThrow();
        });
      }
    }
  });

  // -------------------------------------------------------------------------
  // Defect 1 — the continuation WRITE must push-data-frame the value, so the
  // READ path in the next spend can decode it.
  // -------------------------------------------------------------------------
  describe('defect 1: the continuation write matches the read', () => {
    for (const t of VAR_LEN_TYPES) {
      it(`a mutating method on a ${t} field lowers identically to ByteString`, () => {
        const src = writeSourceFor(t);
        const hex = hexFor(t, WRITE_FILE);
        expect(hex(src(t))).toBe(hex(src('ByteString')));
      });
    }
  });

  // -------------------------------------------------------------------------
  // Defect 2 — a TERMINAL method reading the field needs `_codePart`.
  // -------------------------------------------------------------------------
  describe('defect 2: a terminal read takes the _codePart implicit parameter', () => {
    it('control: a ByteString field already does', () => {
      const program = compileToStack(terminalSource('ByteString'));
      expect(program.methods.find(m => m.name === 'check')?.usesCodePart).toBe(true);
      expect(abiUsesCodePart(terminalSource('ByteString'), READ_FILE, 'check')).toBe(true);
    });

    for (const t of VAR_LEN_TYPES) {
      it(`a ${t} field sets usesCodePart in the Stack IR`, () => {
        const program = compileToStack(terminalSource(t));
        expect(program.methods.find(m => m.name === 'check')?.usesCodePart).toBe(true);
      });

      // The ABI exists only for a source compile, which D9 refuses for
      // SigHashPreimage; the Stack-IR flag above is its evidence.
      if (t !== 'SigHashPreimage') {
        it(`a ${t} field advertises _codePart in the compiled ABI`, () => {
          expect(abiUsesCodePart(terminalSource(t), READ_FILE, 'check')).toBe(true);
        });
      }

      it(`a terminal read of a ${t} field lowers identically to ByteString`, () => {
        const hex = hexFor(t, READ_FILE);
        expect(hex(terminalSource(t))).toBe(hex(terminalSource('ByteString')));
      });
    }

    it('negative control: a terminal read of a RabinSig field does NOT need _codePart', () => {
      // Fixed-width state is extracted at a compile-time offset, so the
      // deserializer never needs the code part. If this ever flipped to true
      // the "identical to ByteString" assertions above would stop
      // discriminating between the two lowerings.
      const program = compileToStack(terminalSameTypeSource('RabinSig'));
      expect(program.methods.find(m => m.name === 'check')?.usesCodePart).toBe(false);
    });
  });

  // -------------------------------------------------------------------------
  // Controls — every state type OTHER than Sig / SigHashPreimage must be
  // byte-identical to the Sig/SigHashPreimage build. The digests below are
  // sha256 of the fold-OFF script hex; a moved byte anywhere else in the
  // state-type tables breaks one. They were re-stamped once, for W1's 3-byte
  // zero-pad before the auto-injected sighash-type pin's OP_BIN2NUM — a change
  // that hits EVERY stateful script equally, which is why the equalities the
  // controls encode (bigint == RabinSig == RabinPubKey, and ByteString ==
  // curve-point-state-width's own ByteString digest) all survive it.
  //
  // `RabinSig` / `RabinPubKey` are the load-bearing entries: they are the
  // types this change must NOT touch.
  // -------------------------------------------------------------------------
  describe('controls: every other state type is byte-unchanged', () => {
    const TERMINAL_PINS: Record<string, string> = {
      bigint: 'f176cc040e818cd980bb6d84335b956070e46419cab9fd49ec66c0fe76674881',
      // W3 / BoolBamboozle re-stamp: `check(expected: boolean)` is a public
      // method with a `boolean` parameter, so its entry now carries the
      // 9-byte ABI-domain gate. The other six rows are unmoved, which is the
      // point of the control — the gate is scoped to boolean PARAMS and does
      // not touch state encoding for any type, boolean included.
      // PR B (#180/#213) re-stamp (PubKey / Sha256 / Addr only): `check(expected: T)`
      // takes a fixed-width parameter, so its entry gains the 6-byte width gate
      // (`OP_OVER OP_SIZE <w> OP_NUMEQUALVERIFY OP_DROP`). Gate-only delta.
      boolean: 'a7b7f3697b02e1021204ec6741e5ffb64c2caf54d68ce163bdb95037cac0885b',
      RabinSig: 'f176cc040e818cd980bb6d84335b956070e46419cab9fd49ec66c0fe76674881',
      RabinPubKey: 'f176cc040e818cd980bb6d84335b956070e46419cab9fd49ec66c0fe76674881',
      PubKey: '8be28ef4b28a4e551ea499b2cd5e94640def0d982d9fc510951e3320f1ebf89d',
      Sha256: 'c97f1a78751f0b604d0c838bc200a5b3e522e4ccd5059ea206d93c2129578d72',
      Addr: 'bbc41899b7531e350aade444fbb86549c0ff6604d63e6d33e30751a2f6779057',
    };

    const WRITE_PINS: Record<string, string> = {
      // F-024 (R14) re-stamp: every mutating method gains the injected
      // `_newAmount >= extractAmount(txPreimage)` value check (+16 B, +17 B for
      // boolean); each check-stripped ANF re-emits the previous digest, and
      // bigint == RabinSig still holds.
      // N-044 re-stamp (ByteString only): the push-data writer gains its
      // PUSHDATA4 arm. Every non-framed row is unmoved.
      // N-045 re-stamp (PubKey only): the continuation writer asserts
      // OP_SIZE 33 OP_NUMEQUALVERIFY before committing a fixed-width field;
      // re-measured byte-identical in all seven tiers (the same script as
      // curve-point-state-width's PubKey write pin). The numeric and framed
      // rows are unmoved.
      // PR B (#180/#213) re-stamp, every row: +7 B for the entry width gate on
      // the injected `_changePKH` (+14 B for PubKey, whose `next: PubKey`
      // param is gated too). Gate-only delta.
      // D25 re-stamp, every row: the mutating method is the contract's only
      // continuation method and is mutate-only, so it commits under
      // SIGHASH_SINGLE|FORKID (no change segment, no `_changePKH` gate).
      // Re-measured in the TS tier; bigint == RabinSig still holds.
      // SINGLE outpoint field re-stamp, every row: the contract gains the hidden
      // `_spentOutpointHash` state field. Re-measured in all seven tiers;
      // bigint == RabinSig still holds.
      ByteString: '450e5c67fb7dc7847236e05115f087cf3f336129e5675d37dae689ed431d6f31',
      PubKey: 'fe321ae1180d9e442a2e45524bcf3e7ccf35b9e6c4b7c985eb78bfa78ffe683a',
      bigint: 'd602969cb4b0a115582861c28fce269ad97995a9ed93d6c762d7a6c3e6198654',
      // W3 / BoolBamboozle re-stamp: `update(next: boolean)` takes a `boolean`
      // parameter and so gains the 9-byte ABI-domain gate. `bigint` and
      // `RabinSig` still agree with each other, which is the equality this
      // table exists to defend.
      boolean: '421c4f5f3a246cd6a68c51ac420e535ad4668ea4f09d28971bf5eed2b4564cb6',
      RabinSig: 'd602969cb4b0a115582861c28fce269ad97995a9ed93d6c762d7a6c3e6198654',
    };

    for (const [type, digest] of Object.entries(TERMINAL_PINS)) {
      it(`terminal read of a ${type} field is byte-unchanged`, () => {
        expect(sha256(hexOf(terminalSameTypeSource(type), READ_FILE))).toBe(digest);
      });
    }

    for (const [type, digest] of Object.entries(WRITE_PINS)) {
      it(`mutating method on a ${type} field is byte-unchanged`, () => {
        expect(sha256(hexOf(mutatingSource(type), WRITE_FILE))).toBe(digest);
      });
    }

    it('the ByteString control read path is byte-unchanged', () => {
      // N-044 re-stamp: the push-data reader reads lengths unsigned,
      // whitelists the header byte and asserts exact consumption.
      expect(sha256(hexOf(terminalSource('ByteString'), READ_FILE))).toBe(
        'b35628c56861b59f86c18c1d2469c86d9318b178aada54a863a27dab8e090386',
      );
    });
  });
});
