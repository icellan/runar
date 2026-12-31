import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { Transaction, UnlockingScript } from '@bsv/sdk';
import { compile } from 'runar-compiler';
import { RunarContract, MockProvider, LocalSigner, buildP2PKHScript } from 'runar-sdk';
import {
  testKey,
  validateContractInput,
} from '../../packages/runar-testing/src/oracle/real-crypto-execution.js';
import { encodeScriptNumber, bytesToHex } from '../../packages/runar-testing/src/vm/utils.js';
import { Tier, buildSourceTiers, compileHex } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0169 — the property-update lift hoisted an else-if condition that can
 * abort out of the branch that guards it.
 *
 * `liftBranchUpdateProps` (pass 04, all seven tiers) flattens a chain whose
 * arms each end in one property write,
 *
 *     if (sel === 0n) { this.a = 1n; } else if (100n / d > 5n) { this.a = 2n; } else { this.a = 3n; }
 *
 * into one conditional assignment per arm. The else-if condition's setup
 * bindings were hoisted to the method's top level, in front of the first
 * arm, so `100n / d` ran on EVERY path. The source takes the first arm for
 * `sel === 0n` and never divides; the script ran OP_DIV with d = 0 and
 * aborted, so the honest spend could not be made.
 *
 * The hoisted condition also fails when it only COMPARES a value that is not
 * a minimal number: `const x = ~d; ... else if (x > 5n)` (or `1n << d`,
 * `d & 255n`, a property or parameter rebound to such a value) runs
 * OP_GREATERTHAN on the `sel === 0n` path, and a non-minimal operand aborts
 * it. So does `~d > 5n` in the condition itself.
 *
 * The fix (pass 04, all seven tiers) is a fail-closed allowlist: the
 * recogniser lifts an else-if only when every binding of its condition setup
 * is a literal, a read of a parameter or property not rebound earlier in the
 * method (a private-helper `method_call` earlier in the method counts as
 * rebinding every mutable property; in a method that is not public, every
 * parameter and mutable property counts as rebound, since the caller supplies
 * them), or `+ - * === !== < > <= >= && ||` / unary `! -` over operands
 * bound in that same setup (`+` on bytes, OP_CAT, excluded). Anything else
 * keeps the chain un-lifted: it is lowered as an ordinary nested `if` with
 * declared property results, so the condition is computed inside the else
 * arm, as written. The other chains still lift, with unchanged bytes (the
 * controls below are pinned to HEAD).
 *
 * Oracle: `@bsv/sdk` Spend through `validateContractInput`. Each spend is
 * built by `RunarContract` with sel as given, d = D_BUILD (a value no shape
 * aborts on) and an explicit candidate next state, and then the `d` push in
 * the unlocking script is rewritten to the d under test. The sighash does
 * not cover the unlocking script, so the transaction stays valid and the
 * verdict is the SCRIPT's own, for every (sel, d, candidate). The expected
 * next state comes from a hand-written source predicate; `null` means the
 * source itself aborts (the guarded operation runs and fails), so the script
 * must reject every candidate.
 *
 * What this proves: per shape, fold ON and fold OFF, the TS reference's
 * script accepts exactly the source's next state for every (sel, d) in the
 * grid and rejects every other candidate; every other available tier emits
 * the TS reference's bytes and canonical ANF; no tier lifts a bug shape (no
 * top-level `update_prop` of a top-level conditional value) and every tier
 * still lifts a control shape; the control shapes keep HEAD's bytes and ANF.
 *
 * What it does NOT prove: execution of the six other tiers' bytes beyond their
 * byte equality with the executed TS bytes; formats other than `.runar.ts`
 * (the lift runs on ANF, after every parser has produced the same AST); that
 * the listed operators are the only ones that can abort (`+` on ByteStrings,
 * OP_CAT, can exceed the element size limit, and `*` / `+` / `-` can exceed
 * the number size limit, only at sizes far beyond any practical input; they
 * are not refused, so a condition using them is still hoisted); the shift and
 * bitwise shapes beyond their first arm (sel = 0): the script's shift and
 * bitwise opcodes work on byte arrays, so the value a taken else-if computes
 * is not the bigint result and those grid points are not checked.
 */

const SRC = (name: string, chain: string, pre = '') =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }
  public step(sel: bigint, d: bigint) {
${pre}${chain}
  }
}
`;

/** Two properties: the position-dispatch form, a different property per arm. */
const SRC2 = (name: string, chain: string, pre = '', post = '') =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  public step(sel: bigint, d: bigint) {
${pre}${chain}${post}
  }
}
`;

/**
 * Two properties plus private helpers that write `b`. A helper that is not
 * inlined stays a `method_call` binding, so its property write is invisible
 * in the calling method's ANF.
 */
const SRC3 = (name: string, members: string, pre: string) =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
${members}
  public step(sel: bigint, d: bigint) {
${pre}    if (sel === 0n) {
      this.a = 1n;
    } else if (this.b > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }
    this.b = 7n;
  }
}
`;

/**
 * Two properties; the dispatch chain sits inside a private helper `pick`
 * (its own ANF method), so its prefix is empty and its inputs come from the
 * caller.
 */
const SRC4 = (name: string, members: string, body: string) =>
  `import { StatefulSmartContract, assert } from 'runar-lang';
class ${name} extends StatefulSmartContract {
  a: bigint;
  b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
${members}
  public step(sel: bigint, d: bigint) {
${body}
  }
}
`;
const PICK = (params: string, cond: string) => `  private pick(${params}): void {
    if (sel === 0n) {
      this.a = 1n;
    } else if (${cond}) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }
  }`;

/** OP_DIV / OP_MOD truncate toward zero, as bigint does. */
interface Shape {
  name: string;
  src: string;
  /**
   * The source's next state (`a`, or `[a, b]` for a two-property shape, from
   * a deployed 7 / [7, 7]); null when the source itself aborts; undefined
   * when the grid point is not checked (see the shift and bitwise shapes).
   */
  spec: (sel: bigint, d: bigint) => bigint | [bigint, bigint] | null | undefined;
  /** Two properties `a`, `b` (SRC2) instead of one. */
  two?: boolean;
  /** Code before the chain (default none). */
  pre?: string;
  control?: boolean;
  /** The d the call is built with (default D_BUILD); the shape must not abort on it. */
  dBuild?: bigint;
}

const SHAPES: Shape[] = [
  {
    name: 'DivElseIf',
    src: SRC('DivElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if (100n / d > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : d === 0n ? null : 100n / d > 5n ? 2n : 3n),
  },
  {
    name: 'ModElseIf',
    src: SRC('ModElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if (100n % d === 0n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : d === 0n ? null : 100n % d === 0n ? 2n : 3n),
  },
  {
    // The terminal `assert(false)` else (the C20 dispatch form).
    name: 'DivAssertFalse',
    src: SRC('DivAssertFalse', `    if (sel === 0n) {
      this.a = 1n;
    } else if (100n / d > 5n) {
      this.a = 2n;
    } else {
      assert(false);
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : d === 0n ? null : 100n / d > 5n ? 2n : null),
  },
  {
    // Four arms; the abortable condition is the last else-if.
    name: 'DivThird',
    src: SRC('DivThird', `    if (sel === 0n) {
      this.a = 1n;
    } else if (sel === 1n) {
      this.a = 2n;
    } else if (100n / d > 5n) {
      this.a = 3n;
    } else {
      this.a = 4n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : sel === 1n ? 2n : d === 0n ? null : 100n / d > 5n ? 3n : 4n),
  },
  {
    // OP_LSHIFT fails on a negative shift count. Only the first arm (sel = 0,
    // which never shifts) is checked: the script's shift is a byte-array
    // shift, so its value for a taken else-if is not the bigint `1n << d`.
    name: 'ShlElseIf',
    src: SRC('ShlElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if ((1n << d) > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
    // 1 << 1001 is a zeroed byte, which `>` refuses as non-minimal.
    dBuild: 5n,
  },
  {
    // OP_RSHIFT, as OP_LSHIFT.
    name: 'ShrElseIf',
    src: SRC('ShrElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if ((100n >> d) > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
    dBuild: 5n,
  },
  {
    // OP_AND fails when its operands differ in length (d = 1001 is two bytes,
    // 300 is two bytes; d = 3 is one).
    name: 'AndElseIf',
    src: SRC('AndElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if ((d & 300n) > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
  },
  {
    // OP_OR has OP_AND's equal-size rule.
    name: 'OrElseIf',
    src: SRC('OrElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if ((d | 300n) > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
  },
  {
    // OP_XOR has OP_AND's equal-size rule.
    name: 'XorElseIf',
    src: SRC('XorElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if ((d ^ 300n) > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
  },
  {
    // Position dispatch: each arm writes a different property, so the refused
    // chain's declared results must carry the property an arm did NOT write.
    name: 'PosDiv',
    two: true,
    src: SRC2('PosDiv', `    if (sel === 0n) {
      this.a = 1n;
    } else if (100n / d > 5n) {
      this.b = 2n;
    } else {
      this.b = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? [1n, 7n] : d === 0n ? null : 100n / d > 5n ? [7n, 2n] : [7n, 3n]),
  },
  {
    // Position dispatch with the terminal `assert(false)` else (TicTacToe's form).
    name: 'PosDivAssertFalse',
    two: true,
    src: SRC2('PosDivAssertFalse', `    if (sel === 0n) {
      this.a = 1n;
    } else if (100n / d > 5n) {
      this.b = 2n;
    } else {
      assert(false);
    }`),
    spec: (sel, d) => (sel === 0n ? [1n, 7n] : d === 0n ? null : 100n / d > 5n ? [7n, 2n] : null),
  },
  {
    // `a` is written by the first and the last arm, `b` by the middle one.
    name: 'PosDivBack',
    two: true,
    src: SRC2('PosDivBack', `    if (sel === 0n) {
      this.a = 1n;
    } else if (100n % d === 0n) {
      this.b = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? [1n, 7n] : d === 0n ? null : 100n % d === 0n ? [7n, 2n] : [3n, 7n]),
  },
  {
    // Finding A: unary `~` in the else-if. OP_INVERT itself does not fail,
    // but `~127` is [80], a non-minimal zero, and OP_GREATERTHAN aborts on it.
    // Only the first arm is checked (a taken `~d > 5n` compares the same
    // non-minimal value in the source too).
    name: 'TildeElseIf',
    src: SRC('TildeElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if (~d > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
  },
  {
    // Finding B1: the value is produced before the chain; the condition only compares it.
    name: 'PreTilde',
    src: SRC('PreTilde', `    if (sel === 0n) {
      this.a = 1n;
    } else if (x > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`, `    const x = ~d;\n`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
  },
  {
    // Finding B2: `1n << d` is a zeroed byte for d >= 8, which `>` refuses.
    // A negative d makes the shift itself fail on every path (not checked).
    name: 'PreShl',
    src: SRC('PreShl', `    if (sel === 0n) {
      this.a = 1n;
    } else if (x > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`, `    const x = 1n << d;\n`),
    spec: (sel, d) => (sel === 0n && d >= 0n ? 1n : undefined),
    dBuild: 5n,
  },
  {
    // Finding B3: `256n & 255n` is [00 00]. OP_AND fails on every path for a
    // d of another length than 255n's two bytes (not checked).
    name: 'PreAnd',
    src: SRC('PreAnd', `    if (sel === 0n) {
      this.a = 1n;
    } else if (x > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`, `    const x = d & 255n;\n`),
    spec: (sel, d) => (sel === 0n && (d === 256n || d === 32767n) ? 1n : undefined),
  },
  {
    // A parameter rebound before the chain: `load_param d` reads the new value.
    name: 'PreParam',
    src: SRC('PreParam', `    if (sel === 0n) {
      this.a = 1n;
    } else if (d > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`, `    d = ~d;\n`),
    spec: (sel) => (sel === 0n ? 1n : undefined),
  },
  {
    // Finding B4: a property written before the chain is read by the condition.
    name: 'PreProp',
    two: true,
    src: SRC2('PreProp', `    if (sel === 0n) {
      this.a = 1n;
    } else if (this.b > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`, `    this.b = ~d;\n`, `\n    this.b = 7n;`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // Round-2 finding C1: a private helper writes `b`; the condition reads it.
    name: 'HelperProp',
    two: true,
    src: SRC3('HelperProp', `  private setB(v: bigint): void { this.b = ~v; }`, `    this.setB(d);\n`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // C2: the helper is called inside an earlier arm.
    name: 'HelperPropInArm',
    two: true,
    src: SRC3('HelperPropInArm', `  private setB(v: bigint): void { this.b = ~v; }`, `    if (sel === 0n) { this.setB(d); }\n`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // C3: through a second helper.
    name: 'HelperPropNested',
    two: true,
    src: SRC3('HelperPropNested', `  private setB(v: bigint): void { this.b = ~v; }
  private outer(v: bigint): void { this.setB(v); }`, `    this.outer(d);\n`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // C4: the helper stores `1n << v` (a zeroed byte for v >= 8). A negative
    // d fails the shift itself on every path (not checked).
    name: 'HelperPropShl',
    two: true,
    src: SRC3('HelperPropShl', `  private setB(v: bigint): void { this.b = 1n << v; }`, `    this.setB(d);\n`),
    spec: (sel, d) => (sel === 0n && d >= 0n ? [1n, 7n] : undefined),
    dBuild: 5n,
  },
  {
    // Round-3 finding D1: the chain is in a private helper; the caller passes `~d`.
    name: 'HelperChainParam',
    two: true,
    src: SRC4('HelperChainParam', PICK('sel: bigint, x: bigint', 'x > 5n'), `    this.pick(sel, ~d);`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // D1b: the caller passes `1n << d` (a zeroed byte for d >= 8).
    name: 'HelperChainParamShl',
    two: true,
    src: SRC4('HelperChainParamShl', PICK('sel: bigint, x: bigint', 'x > 5n'), `    this.pick(sel, 1n << d);`),
    spec: (sel, d) => (sel === 0n && d >= 0n ? [1n, 7n] : undefined),
    dBuild: 5n,
  },
  {
    // D2: the helper's chain reads a property the caller wrote.
    name: 'HelperChainProp',
    two: true,
    src: SRC4('HelperChainProp', PICK('sel: bigint', 'this.b > 5n'), `    this.b = ~d;
    this.pick(sel);
    this.b = 7n;`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // D3: as D2, `b` written through a second helper.
    name: 'HelperChainPropByHelper',
    two: true,
    src: SRC4('HelperChainPropByHelper', `  private setB(v: bigint): void { this.b = ~v; }
${PICK('sel: bigint', 'this.b > 5n')}`, `    this.setB(d);
    this.pick(sel);
    this.b = 7n;`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // Reviewer control: D1 with the condition kept off the lift by a ternary.
    name: 'HelperChainTernary',
    two: true,
    src: SRC4('HelperChainTernary', PICK('sel: bigint, x: bigint', '(sel === 9n ? 0n : x) > 5n'), `    this.pick(sel, ~d);`),
    spec: (sel) => (sel === 0n ? [1n, 7n] : undefined),
  },
  {
    // Reviewer control: the helper called with a plain `d`. No longer lifted
    // (a helper's parameters are never trusted); correct on every sel and d.
    name: 'HelperChainPlain',
    two: true,
    src: SRC4('HelperChainPlain', PICK('sel: bigint, x: bigint', 'x > 5n'), `    this.pick(sel, d);`),
    spec: (sel, d) => (sel === 0n ? [1n, 7n] : d > 5n ? [2n, 7n] : [3n, 7n]),
  },
  {
    // A ternary in the condition: an `if` in the setup, never lifted (HEAD too).
    name: 'TernaryElseIf',
    src: SRC('TernaryElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if ((d > 5n ? d : 0n) > 3n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : (d > 5n ? d : 0n) > 3n ? 2n : 3n),
  },
  {
    // A builtin call in the condition: a `call` in the setup, never lifted (HEAD too).
    name: 'CallElseIf',
    src: SRC('CallElseIf', `    if (sel === 0n) {
      this.a = 1n;
    } else if (abs(d) > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`).replace('{ StatefulSmartContract, assert }', '{ StatefulSmartContract, assert, abs }'),
    spec: (sel, d) => (sel === 0n ? 1n : (d < 0n ? -d : d) > 5n ? 2n : 3n),
  },
  {
    // Control: unary minus is on the allowlist and still lifts.
    name: 'CtlNeg',
    control: true,
    src: SRC('CtlNeg', `    if (sel === 0n) {
      this.a = 1n;
    } else if (-d > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : -d > 5n ? 2n : 3n),
  },
  {
    // Control: `!` and `+` over a parameter still lift.
    name: 'CtlNotAdd',
    control: true,
    src: SRC('CtlNotAdd', `    if (sel === 0n) {
      this.a = 1n;
    } else if (!(d + 1n > 5n)) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : !(d + 1n > 5n) ? 2n : 3n),
  },
  {
    // Control: a plain comparison in the else-if still lifts.
    name: 'CtlCompare',
    control: true,
    src: SRC('CtlCompare', `    if (sel === 0n) {
      this.a = 1n;
    } else if (d > 5n) {
      this.a = 2n;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : d > 5n ? 2n : 3n),
  },
  {
    // Control: a division in an arm's VALUE stays inside that arm and lifts.
    name: 'CtlDivInArm',
    control: true,
    src: SRC('CtlDivInArm', `    if (sel === 0n) {
      this.a = 1n;
    } else if (d > 5n) {
      this.a = 100n / d;
    } else {
      this.a = 3n;
    }`),
    spec: (sel, d) => (sel === 0n ? 1n : d > 5n ? 100n / d : 3n),
  },
];

const SELS = [0n, 1n, 2n];
const DS = [0n, -1n, 1n, 3n, 10n, 50n, 127n, 256n, 32767n, -127n];
const CANDIDATES = [0n, 1n, 2n, 3n, 4n, 10n, 16n, 20n];
const V2 = [1n, 2n, 3n, 7n];
const CANDIDATES2: [bigint, bigint][] = V2.flatMap((a) => V2.map((b): [bigint, bigint] => [a, b]));
const key = (v: bigint | [bigint, bigint]) => (Array.isArray(v) ? v.join(',') : String(v));
/** A d every shape computes on without aborting; its push is a 2-byte data push. */
const D_BUILD = 1001n;

/** The chunk that pushes `v` minimally (MINIMALDATA). */
function pushChunk(v: bigint): { op: number; data?: number[] } {
  const b = Array.from(encodeScriptNumber(v));
  if (b.length === 0) return { op: 0 };
  if (b.length === 1 && b[0]! >= 1 && b[0]! <= 16) return { op: 0x50 + b[0]! };
  if (b.length === 1 && b[0] === 0x81) return { op: 0x4f };
  return { op: b.length, data: b };
}

/** Replace the one push of `from`; fail unless exactly one chunk pushes it. */
function rewriteD(unlocking: UnlockingScript, from: bigint, to: bigint): UnlockingScript {
  const want = pushChunk(from);
  const same = (c: { op: number; data?: number[] }) =>
    c.op === want.op && bytesToHex(Uint8Array.from(c.data ?? [])) === bytesToHex(Uint8Array.from(want.data ?? []));
  const hits = unlocking.chunks.map((c, i) => (same(c) ? i : -1)).filter((i) => i >= 0);
  if (hits.length !== 1) throw new Error(`d push of ${from} is pushed by ${hits.length} chunks`);
  return new UnlockingScript(unlocking.chunks.map((c, i) => (i === hits[0] ? pushChunk(to) : c)));
}

interface Verdict {
  accepted: boolean;
  error?: string;
}

/**
 * A rejection counts only when the script itself fails: the final truthiness
 * test or OP_VERIFY, or an arithmetic opcode failing on its operands.
 */
const SCRIPT_REJECTION = /truthy|OP_DIV cannot divide by zero|OP_MOD cannot divide by zero|OP_(AND|OR|XOR) requires the top two stack items to be the same size|OP_LSHIFT requires|OP_RSHIFT requires|non-minimally encoded script number/;

/** Deploy `src` with a = 7, then return the script's verdict per (d, candidate) for one sel. */
async function verdicts(s: Shape, sel: bigint, fold: 'on' | 'off'): Promise<Map<string, Verdict>> {
  const compiled = compile(s.src, { fileName: `${s.name}.runar.ts`, disableConstantFolding: fold === 'off' });
  if (!compiled.artifact) throw new Error(`compile failed: ${compiled.diagnostics.map((d) => d.message).join('; ')}`);
  const out = new Map<string, Verdict>();
  for (const cand of s.two ? CANDIDATES2 : CANDIDATES) {
    const tk = testKey('alice');
    const signer = new LocalSigner(tk.privKey);
    // The provider's own broadcast check would refuse every wrong candidate
    // before the script is asked; the verdict below is the script's.
    const provider = new MockProvider('testnet', { validateBroadcasts: false });
    provider.addUtxo(await signer.getAddress(), {
      txid: tk.privKey.slice(0, 64),
      outputIndex: 0,
      satoshis: 500_000,
      script: buildP2PKHScript(tk.pubKey),
    });
    const contract = new RunarContract(compiled.artifact, s.two ? [7n, 7n] : [7n]);
    await contract.deploy(provider, signer, {});
    const deployTx = Transaction.fromHex(provider.getBroadcastedTxs()[0]!);
    const dBuild = s.dBuild ?? D_BUILD;
    await contract.call('step', [sel, dBuild], provider, signer, {
      newState: Array.isArray(cand) ? { a: cand[0], b: cand[1] } : { a: cand },
    });
    const callHex = provider.getBroadcastedTxs()[1]!;
    for (const d of DS) {
      const tx = Transaction.fromHex(callHex);
      tx.inputs[0]!.unlockingScript = rewriteD(tx.inputs[0]!.unlockingScript!, dBuild, d);
      let v: Verdict;
      try {
        v = { accepted: validateContractInput(tx, 0, deployTx, 0) };
      } catch (e) {
        v = { accepted: false, error: e instanceof Error ? e.message : String(e) };
      }
      out.set(`${d}/${key(cand)}`, v);
    }
  }
  return out;
}

/** Canonical ANF text: sorted keys, no `sourceLoc`, bigints as numbers. */
function canonicalAnf(anf: unknown): string {
  const norm = (v: unknown): unknown => {
    if (typeof v === 'bigint') return Number(v);
    if (Array.isArray(v)) return v.map(norm);
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(
        Object.keys(v as object)
          .filter((k) => k !== 'sourceLoc')
          .sort()
          .map((k) => [k, norm((v as Record<string, unknown>)[k])]),
      );
    }
    return v;
  };
  return JSON.stringify(norm(anf));
}

function tsAnf(src: string, fileName: string, off: boolean): string {
  const r = compile(src, { fileName, disableConstantFolding: off });
  if (!r.anf) throw new Error(`${fileName}: ${r.diagnostics.map((d) => d.message).join('; ')}`);
  return canonicalAnf(r.anf);
}

function nativeAnf(tier: Tier, path: string, off: boolean): string {
  const fold = off ? ['--disable-constant-folding'] : [];
  const argv = [...tier.prefix, ...(tier.id === 'zig' ? ['compile', path] : ['--source', path]), '--emit-ir', ...fold];
  const res = spawnSync(tier.cmd!, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  if (res.error || res.status !== 0) {
    throw new Error(`${tier.id} --emit-ir exited ${res.status}: ${`${res.stderr ?? ''}${res.stdout ?? ''}`.slice(0, 400)}`);
  }
  return canonicalAnf(JSON.parse(res.stdout));
}

/**
 * Lifted assignments, summed over every ANF method (a chain can sit in a
 * private helper): top-level `update_prop`s whose value is a top-level `if`
 * (the lift's output shape). A chain lowered as a nested `if` keeps its
 * property writes inside the arms and has none.
 */
function liftedUpdates(canonical: string): number {
  const anf = JSON.parse(canonical) as {
    methods: { name: string; body: { name: string; value: { kind: string; value?: string } }[] }[];
  };
  let n = 0;
  for (const { body } of anf.methods) {
    const ifs = new Set(body.filter((b) => b.value.kind === 'if').map((b) => b.name));
    n += body.filter((b) => b.value.kind === 'update_prop' && ifs.has(b.value.value!)).length;
  }
  return n;
}

const sha16 = (s: string) => createHash('sha256').update(s).digest('hex').slice(0, 16);

/**
 * HEAD (69c6b7271, before this fix) for the control shapes, fold ON / OFF.
 * The stateful ones were re-pinned on 2026-12-28 for the `_spentOutpointHash` state field.
 */
const HEAD_PINS: Record<string, { hex: { on: string; off: string }; anf: { on: string; off: string } }> = {
  CtlCompare: { hex: { on: '9b74b8ea6c3138e5', off: '9b74b8ea6c3138e5' }, anf: { on: '54cf40e488b78d2d', off: '54cf40e488b78d2d' } },
  CtlDivInArm: { hex: { on: '0d2f33ddac86b6fb', off: '0d2f33ddac86b6fb' }, anf: { on: '6c3bb0dadb121c33', off: '6c3bb0dadb121c33' } },
  CtlNeg: { hex: { on: '28eac6461d82702f', off: '28eac6461d82702f' }, anf: { on: '4ecce19423dc473c', off: '4ecce19423dc473c' } },
  CtlNotAdd: { hex: { on: '959ba603ee19deb7', off: '959ba603ee19deb7' }, anf: { on: '22fefe3a0ca80396', off: '22fefe3a0ca80396' } },
};

const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });
const TIERS = buildSourceTiers().filter((t) => t.cmd !== null);
const TS_TIER = TIERS.find((t) => t.id === 'ts');

let dir = '';
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0169-lift-abort-'));
});
afterAll(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('F-0169: the property-update lift keeps an abortable else-if condition inside its branch — seven tiers, executed on @bsv/sdk', () => {
  it('the TS reference and at least one other tier are available (all seven in CI)', () => {
    expect(TS_TIER).toBeDefined();
    expect(TIERS.length).toBeGreaterThanOrEqual(2);
    if (isCiEnv(process.env)) expect(TIERS.length).toBe(7);
  });

  for (const s of SHAPES) {
    for (const fold of ['on', 'off'] as const) {
      it(`${s.name} (fold ${fold}): the script accepts exactly the source's next state for every (sel, d)`, async () => {
        const bad: string[] = [];
        for (const sel of SELS) {
          const got = await verdicts(s, sel, fold);
          for (const d of DS) {
            const right = s.spec(sel, d);
            if (right === undefined) continue;
            const cands = s.two ? CANDIDATES2 : CANDIDATES;
            const rk = right === null ? null : key(right);
            for (const cand of cands) {
              const ck = key(cand);
              const v = got.get(`${d}/${ck}`)!;
              if (v.accepted !== (ck === rk)) bad.push(`sel=${sel} d=${d} next=${ck}: ${v.accepted ? 'accepted' : `rejected (${v.error})`}; source: ${rk}`);
              if (!v.accepted && !SCRIPT_REJECTION.test(v.error ?? '')) bad.push(`sel=${sel} d=${d} next=${ck} rejected for another reason: ${v.error}`);
            }
            if (rk !== null && !cands.some((c) => key(c) === rk)) bad.push(`sel=${sel} d=${d}: source value ${rk} is not a candidate`);
          }
        }
        expect(bad).toEqual([]);
      }, 300_000);
    }

    it(`${s.name}: every tier emits the TS reference's bytes and ANF, fold ON and OFF, ${s.control ? 'and still lifts the chain' : 'and does not lift the chain'}`, () => {
      const p = join(dir, `${s.name}.runar.ts`);
      writeFileSync(p, s.src);
      for (const off of [false, true]) {
        const ref = compileHex(off ? foldOff(TS_TIER!) : TS_TIER!, p);
        const refAnf = tsAnf(s.src, `${s.name}.runar.ts`, off);
        const liftCheck = (anf: string, who: string) =>
          s.control
            ? expect(liftedUpdates(anf), who).toBeGreaterThanOrEqual(2)
            : expect(liftedUpdates(anf), who).toBe(0);
        liftCheck(refAnf, `ts fold ${off ? 'off' : 'on'}`);
        for (const t of TIERS) {
          if (t.id === 'ts') continue;
          const anf = nativeAnf(t, p, off);
          liftCheck(anf, `${t.id} fold ${off ? 'off' : 'on'}`);
          expect(compileHex(off ? foldOff(t) : t, p), `${t.id} hex fold ${off ? 'off' : 'on'}`).toBe(ref);
          expect(anf, `${t.id} anf fold ${off ? 'off' : 'on'}`).toBe(refAnf);
        }
      }
    }, 600_000);
  }

  for (const [name, pin] of Object.entries(HEAD_PINS)) {
    it(`${name} (control): every tier emits HEAD's ANF and bytes, fold ON and OFF`, () => {
      const s = SHAPES.find((x) => x.name === name)!;
      const p = join(dir, `${name}-pin.runar.ts`);
      writeFileSync(p, s.src);
      for (const fold of ['on', 'off'] as const) {
        const off = fold === 'off';
        expect(sha16(tsAnf(s.src, `${name}.runar.ts`, off)), `ts anf fold ${fold}`).toBe(pin.anf[fold]);
        for (const t of TIERS) {
          expect(sha16(compileHex(off ? foldOff(t) : t, p)), `${t.id} hex fold ${fold}`).toBe(pin.hex[fold]);
          if (t.id !== 'ts') expect(sha16(nativeAnf(t, p, off)), `${t.id} anf fold ${fold}`).toBe(pin.anf[fold]);
        }
      }
    }, 600_000);
  }

  it('every control shape is pinned', () => {
    expect(Object.keys(HEAD_PINS).sort()).toEqual(SHAPES.filter((s) => s.control).map((s) => s.name).sort());
  });
});
