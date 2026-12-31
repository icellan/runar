/**
 * F-0149: the TestContract interpreter must abort exactly where the deployed
 * script aborts, for the numeric consumers it used to skip and for boolean
 * truthiness.
 *
 * (1) Non-minimal numeric operands. Only the byte-array ops (`<< >> & | ^ ~`)
 *     can leave a non-minimal script number on the stack (`1 >> 1` = [0x00],
 *     `257 & 255` = [0x01 0x00]). The binary arithmetic/comparison ops already
 *     route their operands through `assertMinimalNumericOperand`; these did not:
 *       - unary `-`           -> OP_NEGATE
 *       - `++` / `--`         -> OP_ADD / OP_SUB with 1
 *       - ByteString `d[i]`   -> `i` is OP_SPLIT's position operand
 *     Each of them decodes with fRequireMinimal and aborts in a version-1
 *     transaction (version > 1 is exempt, see `consensus-spend.ts`).
 *
 *     `sha256Finalize`'s msgBitLen is the deliberate counter-example: the
 *     codegen feeds it ONLY to `9 OP_NUM2BIN`, whose VALUE operand is
 *     re-minimised rather than checked, so the script ACCEPTS a non-minimal
 *     msgBitLen. Adding the check there would be a false abort; the control
 *     below pins "both accept".
 *
 * (2) Truthiness. Bitcoin Script's CastToBool is false for every encoding of
 *     zero, including negative zero ([0x80], [0x00 0x80]). The interpreter's
 *     `bytes` arm called any non-zero byte truthy. In a compiled contract that
 *     arm is reached only through a `boolean` public-method parameter handed raw
 *     bytes, and there the deployed script never reaches CastToBool: the
 *     compiler's BoolBamboozle gate (05-stack-lower.ts emitBooleanParamGate)
 *     rejects anything but [] and [0x01] first. So the interpreter needs both:
 *     the same gate at the public entry (differential table below), and the
 *     CastToBool rule itself (checked against `Spend` on a hand-built
 *     `OP_IF` script, through an AST that skips the typechecker, since that is
 *     the only way the `bytes` arm is reached past the gate).
 *
 * What this does NOT prove: the other six tiers' interpreters (separate items);
 * a dead `y++` that DCE removes (the interpreter still aborts; same convention
 * as the existing binary-op check); the ByteString index's VALUE signedness
 * (`d[i]` is OP_BIN2NUM on chain, unsigned in the interpreter: reported, not
 * fixed here).
 */
import { describe, it, expect } from 'vitest';
import { LockingScript, UnlockingScript } from '@bsv/sdk';
import { parse } from 'runar-compiler';
import { runTriModalExecution } from '../oracle/tri-modal-execution.js';
import { newConsensusSpend, CONSENSUS_SPEND_CONTEXT } from '../consensus-spend.js';
import { RunarInterpreter } from '../interpreter/interpreter.js';
import { buildWitness } from '../oracle/witness.js';

const SRC = (params: string, body: string) => `import { SmartContract, assert, sha256Finalize, ByteString } from 'runar-lang';

export class S extends SmartContract {
  readonly d: ByteString;
  constructor(d: ByteString) { super(d); this.d = d; }
  public f(${params}) { ${body} }
}
`;

function run(params: string, body: string, args: unknown[], fold: boolean, d = '1122') {
  return runTriModalExecution({
    source: SRC(params, body),
    fileName: 'S.runar.ts',
    method: 'f',
    args: args as never,
    constructorArgs: { d },
    disableConstantFolding: fold,
  });
}

const INTERP_NONMIN = /non-minimally encoded script number consumed by/;
const SPEND_NONMIN = /non-minimally encoded script number/;

// [label, body, non-minimal arg, minimal control body, minimal arg]
const NUMERIC_CASES: [string, string, bigint, string, bigint][] = [
  ['unary - of [00]', 'assert(-(i >> 1n) === 0n);', 1n, 'assert(-(i >> 1n) === -1n);', 2n],
  // `&` needs equal-length operands: 511 & 255 = [ff 01] & [ff 00] = [ff 00],
  // the MINIMAL encoding of 255 (the 0x00 carries the sign).
  ['unary - of [01 00]', 'assert(-(i & 255n) === -1n);', 257n, 'assert(-(i & 255n) === -255n);', 511n],
  ['postfix ++', 'let y: bigint = i >> 1n; y++; assert(y === 1n);', 1n, 'let y: bigint = i >> 1n; y++; assert(y === 2n);', 2n],
  ['prefix ++', 'let y: bigint = i >> 1n; ++y; assert(y === 1n);', 1n, 'let y: bigint = i >> 1n; ++y; assert(y === 2n);', 2n],
  ['postfix --', 'let y: bigint = i >> 1n; y--; assert(y === -1n);', 1n, 'let y: bigint = i >> 1n; y--; assert(y === 0n);', 2n],
  ['prefix --', 'let y: bigint = i & 255n; --y; assert(y === 0n);', 257n, 'let y: bigint = i & 255n; --y; assert(y === 254n);', 511n],
  ['ByteString index [00]', 'const b: bigint = this.d[i >> 1n]; assert(b === 17n);', 1n, 'const b: bigint = this.d[i >> 1n]; assert(b === 34n);', 2n],
  ['ByteString index [01 00]', 'const b: bigint = this.d[i & 255n]; assert(b === 34n);', 257n, 'const b: bigint = this.d[i >> 1n]; assert(b === 34n);', 2n],
];

describe('F-0149 (1): non-minimal operand into -, ++/--, ByteString index', () => {
  for (const fold of [true, false]) {
    const mode = fold ? 'fold-OFF' : 'fold-ON';
    for (const [label, body, nonMin, ctrlBody, minArg] of NUMERIC_CASES) {
      it(`${label}: both engines abort on the non-minimal operand (${mode})`, () => {
        const r = run('i: bigint', body, [nonMin], fold);
        expect(r.spendAccepted).toBe(false);
        expect(r.spendError).toMatch(SPEND_NONMIN);
        expect(r.interpreterAccepted).toBe(false);
        expect(r.interpreterError).toMatch(INTERP_NONMIN);
      });
      it(`${label}: minimal operand still accepts on both (${mode})`, () => {
        const r = run('i: bigint', ctrlBody, [minArg], fold);
        expect(r.spendAccepted).toBe(true);
        expect(r.interpreterAccepted).toBe(true);
      });
    }

    // Control, passes before and after: OP_NUM2BIN re-minimises its value
    // operand, so the script accepts a non-minimal msgBitLen. sha256("").
    it(`sha256Finalize accepts a non-minimal msgBitLen on both (${mode})`, () => {
      const r = run(
        'i: bigint',
        "assert(sha256Finalize(toByteString('6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19'), toByteString(''), i >> 1n) === toByteString('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'));",
        [1n],
        fold,
      );
      expect(r.spendAccepted).toBe(true);
      expect(r.interpreterAccepted).toBe(true);
    });
  }
});

const hex = (s: string) => Uint8Array.from(Buffer.from(s, 'hex'));

describe('F-0149 (2a): boolean public param handed raw bytes / bigints agrees with Spend', () => {
  const VALUES: [string, unknown][] = [
    ['[]', hex('')], ['[00]', hex('00')], ['[80]', hex('80')], ['[00 80]', hex('0080')],
    ['[80 00]', hex('8000')], ['[00 00]', hex('0000')], ['[01]', hex('01')], ['[02]', hex('02')],
    ['0n', 0n], ['1n', 1n], ['2n', 2n], ['-1n', -1n], ['true', true], ['false', false],
  ];
  const CONTEXTS: [string, string][] = [
    ['assert', 'assert(flag);'],
    ['if', 'let r: bigint = 0n; if (flag) { r = 1n; } assert(r === 1n);'],
    ['ternary', 'assert((flag ? 1n : 0n) === 1n);'],
    ['!', 'assert(!flag);'],
    ['&&', 'assert(flag && true);'],
  ];
  for (const [ctx, body] of CONTEXTS) {
    for (const [label, v] of VALUES) {
      it(`${ctx} with ${label}`, () => {
        const r = run('flag: boolean', body, [v], true);
        expect(r.interpreterAccepted, `interp: ${r.interpreterError}; spend: ${r.spendError}`).toBe(r.spendAccepted);
      });
    }
  }
});

describe('F-0149 (2b): the interpreter truthiness rule is CastToBool (vs Spend OP_IF)', () => {
  // `assert(b)` on a ByteString is refused by the typechecker, so parse only:
  // this reaches the interpreter's `bytes` truthiness arm directly.
  const ast = parse(SRC('b: ByteString', 'assert(b);'), 'S.runar.ts').contract!;

  function spendTruthy(b: Uint8Array): boolean {
    // <b> OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF ; final top must be truthy.
    // buildWitness emits the consensus-minimal push for b.
    const push = Buffer.from(buildWitness([b])).toString('hex');
    try {
      const spend = newConsensusSpend({
        ...CONSENSUS_SPEND_CONTEXT,
        otherInputs: [],
        outputs: [],
        lockingScript: LockingScript.fromHex('6351670068'),
        unlockingScript: UnlockingScript.fromHex(push),
      });
      return spend.validate() === true;
    } catch {
      return false;
    }
  }

  for (const s of ['', '00', '80', '0080', '0000', '000080', '8000', '01', '0001', '02', 'ff']) {
    it(`[${s}]`, () => {
      const b = hex(s);
      const interp = new RunarInterpreter({ d: { kind: 'bytes', value: new Uint8Array() } });
      const res = interp.executeMethod(ast, 'f', { b: { kind: 'bytes', value: b } });
      expect(res.success).toBe(spendTruthy(b));
    });
  }
});
