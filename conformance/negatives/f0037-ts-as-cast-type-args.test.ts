import { describe, it, expect, beforeAll } from 'vitest';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BrokenTier, buildSourceTiers, judge } from './tier-harness.js';

/**
 * F-0037 — on `.runar.ts`, the `<` after a type is read the way TypeScript
 * reads it, and a type argument list can no longer swallow statements.
 *
 * The audit shape (CL-BUG-493, `AsMin.runar.ts`, verbatim below as `AUDIT`):
 *
 *   const m = a as bigint < b ? a : b;
 *   assert(checkSig(sig, this.pk));
 *   const ok = m > -1n;
 *   assert(m < 10n);
 *
 * TypeScript reads `(a as bigint) < b`: a keyword type takes no type
 * arguments. The Python, Ruby, Zig and Java tiers parse `.runar.ts` by hand.
 * Their type parser took any `<` after a type name as the start of type
 * arguments, and skipped tokens counting only `<` and `>` until the count
 * returned to zero: across `;`, `)` and `}`. Here that deleted everything up
 * to the `>` of `m > -1n`, the `assert(checkSig(...))` included.
 *
 * Measured at 324d467cc, before this change, on `AUDIT`:
 *   - TS, Rust:           6e9f637c776777687c00ad4f787ca05a7b7c9f77 (correct)
 *   - Python, Ruby, Java: 7c8c5a9f7777        (no OP_CHECKSIG at all)
 *   - Zig:                7c4f5a7b7c9f777777  (no OP_CHECKSIG at all)
 *   - Go:                 refused (`unparseable ERROR near "b ? a :"`)
 * The same deletion happened at a declaration (`let m: bigint < b; ...`) and
 * after an identifier type (`a as Foo < b ? a : b; ...`), where TS and Rust
 * refuse the source. Most other spellings were refused, but only by accident:
 * the text left after the deletion did not parse.
 *
 * The fix is in those four hand-written parsers only, and has three rules:
 *   1. A TypeScript keyword or literal type (`KEYWORD_TYPES`, measured
 *      against the TS tier) takes no type arguments. The `<` after one is the
 *      less-than operator.
 *   2. A `<` on a later line than the type name is the less-than operator
 *      too. That is TypeScript's own rule; TS and Rust compile
 *      `a as Foo⏎ < b` as a comparison.
 *   3. After any other type name `<` still opens type arguments, as in
 *      TypeScript, but the skip is bounded by the shape of a type list. A
 *      token that cannot continue one is an error. No `;` outside `{...}`,
 *      no unbalanced bracket, no operator or `=`, no two adjacent operands,
 *      no `(` after an operand, and no `(` inside any bracket group: so no
 *      call, assignment or statement can sit inside what is skipped.
 *
 * It moves no bytes for a program that compiled on all seven tiers before:
 * `KEPT` pins those to the script measured before the change.
 *
 * What this proves, per case:
 *   - `COMPARISONS`: Python, Ruby, Zig, Java, TS and Rust emit the script of
 *     the parenthesised control. The first case is the audit probe with the
 *     reviewer's expected bytes.
 *   - `REFUSED`: all seven tiers refuse, and the four fixed tiers refuse with
 *     the new sentence where the case marks it.
 *   - `KEPT`: all seven tiers still emit the pre-fix script.
 *   - `OVER_REFUSED`: the split below is exactly as recorded.
 *   - `TERMINATES`: the four fixed tiers answer within `SHORT_TIMEOUT_MS`.
 *     A hang fails the case; a refusal passes.
 *   - `KNOWN_OPEN`: the per-tier split is exactly as recorded (see below).
 *
 * MEASURED EXCEPTION, pinned as `goRefuses`: the Go tier refuses
 * `as bigint <` (its tree-sitter grammar reports a syntax error). That is a
 * refusal, not a wrong script. Not changed here.
 *
 * KNOWN OVER-REFUSAL, recorded on purpose and pinned as `OVER_REFUSED`. It
 * is a CLASS, not a list: any type argument of a NON-Rúnar generic type whose
 * tokens break rule 3 is refused by the four fixed tiers, though TypeScript
 * accepts it and the type is erased. The four tiers compiled these before
 * (measured on the pre-fix Python parser); now they refuse, and the tiers
 * that are not changed here still answer as they did. The class is:
 *   - `(` after an operand or inside any bracket group: a function type
 *     nested in a parameter list, a method or call signature in an object
 *     type, a function-typed property, `new () => A`, nested parentheses,
 *     parentheses inside a tuple, `import('x').Y`;
 *   - a token outside the allowed set: `extends` ... `?` ... `:` (conditional
 *     type), `-` (negative literal), `=` (default in an object type);
 *   - a separator with no operand before it: leading `|`, trailing comma,
 *     the empty list `Foo<>`.
 * Rule 3 cannot tell these from an expression without a full TypeScript type
 * parser. Rúnar has one generic type, `FixedArray<T, N>`, which does not go
 * through this skip. The fifteen pinned shapes are samples of the class.
 *
 * NO HANG, pinned as `TERMINATES`. The parsers skip top-level text with a
 * brace-counting `skipStatement`. It returned on a `}` that closes nothing
 * WITHOUT consuming it, and its only callers are top-level loops that call it
 * again: so a stray `}` looped forever on Python, Ruby, Zig and Java (TS, Go
 * and Rust refuse). The bounded skip of rule 3 stops at such a `}`, so it
 * fed that loop from inputs that used to terminate. `skipStatement` now
 * reports `Declaration or statement expected` and consumes the `}`. Every
 * input that reaches that branch hung before, so no program that compiled
 * can be refused by it. The Zig tier's bracket stack has no depth cap any
 * more: 65-deep and 70-deep type arguments answer the same on all four.
 * One oddity: `Foo<` + 70 `{` + 70 `}` + `>` is compiled by the four tiers
 * (before and after) and refused by TS, Go and Rust. It is junk inside an
 * erased type; no token outside the brackets is skipped. The case passes on
 * that script or on a refusal.
 *
 * KNOWN OPEN, pinned as `KNOWN_OPEN` (review item 3B, NOT fixed here): the
 * `as` cast binds too loosely in the four hand-written parsers. TypeScript
 * reads `a as bigint < b as bigint - c` as `((a as bigint) < (b as bigint))
 * - c`, a type error, and TS, Go and Rust refuse it. Before this change the
 * four tiers refused it too, by accident, through the swallow. Now Python,
 * Ruby and Java read `a < (b - c)` and compile it, and Zig either refuses or
 * compiles `ok = a < b` and drops `- c`. So four tiers accept a source the
 * reference refuses, with two different scripts. The class is older than
 * this change (`const ok = a < b as bigint - c` splits the same way at
 * HEAD), and fixing it moves bytes for sources that compile today
 * (`a + b as bigint * c`), so it is its own item. When that item lands,
 * these two pins must flip to "refused by every tier".
 *
 * What it does NOT prove (each measured, each open, none changed here):
 *   - `as` precedence: `a + b as bigint * c` is `(a + b) * c` on TS, Go and
 *     Rust and `a + b * c` on Python, Ruby and Java (Zig refuses). Different
 *     scripts, no token deleted;
 *   - union and intersection types after `as`: `a as bigint | b` is `a` on TS,
 *     Go and Rust, and the bitwise `a | b` on Python, Zig, Ruby and Java;
 *   - `Foo<Bar<Baz>>` closed by a `>>` token: refused by the four fixed tiers;
 *   - `a as bigint <= b`: refused by Rust. `a as bigint << 2n` and `>> 1n`:
 *     refused by Zig. `a! as bigint < b`: refused by five tiers;
 *   - the other eight surfaces. None has an `as` cast expression (Zig's
 *     `@as(T, x)` is parenthesised), but their type parsers carry the same
 *     unbounded skip at declaration sites. One hit was measured: on
 *     `.runar.java`, `Bigint < value; assertThat(...); boolean q = value > m
 *     = value;` loses the `assertThat` on the Zig tier (six tiers refuse);
 *   - that no other non-advancing loop exists. `TERMINATES` pins the shapes
 *     listed there; a malformed PARAMETER type (`a: bigint<, b: bigint`)
 *     still hangs the Zig tier, as it did before (filed separately);
 *   - execution. The audit ran the wrong script against a junk signature;
 *     this gate compares scripts only.
 */

const DIAG = /'>' expected to close the type argument list/;

const HEAD = `import { SmartContract, assert, checkSig } from "runar-lang";
import type { PubKey, Sig } from "runar-lang";
export class AsMin extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
`;

/** CL-BUG-493 `AsMin.runar.ts`, verbatim: two bigint parameters. */
const AUDIT = `${HEAD}  public unlock(sig: Sig, a: bigint, b: bigint) {
    const m = a as bigint < b ? a : b;
    assert(checkSig(sig, this.pk));
    const ok = m > -1n;
    assert(m < 10n);
  }
}
`;
const AUDIT_HEX = '6e9f637c776777687c00ad4f787ca05a7b7c9f77';

function src(body: string): string {
  const lines = body.split('\n').map((l) => `    ${l}\n`).join('');
  return `${HEAD}  public unlock(sig: Sig, a: bigint, b: bigint, c: bigint) {\n${lines}  }\n}\n`;
}

const SIG = 'assert(checkSig(sig, this.pk));';
const TAIL = `\n${SIG}\nassert(c > 0n);`;

/** Scripts of the cast-free controls, measured on all seven tiers at 324d467cc. */
const LT_HEX = '7b7b9f697c00ad00a0'; // assert(a < b); SIG; assert(c > 0n);
const GT_HEX = '7b7ba0697c00ad00a0'; // assert(a > b); SIG; assert(c > 0n);
const TERNARY_HEX = '527952799f637b7b75677c7b75687b00ad4f787ca05a7b7c9f7777';
const IF_HEX = '7b7b9f637c00ad677600a069776851a0';
const AND_HEX = '7b7b9f6300a0670077686900ac';
const SIG_FIRST_HEX = '537a00ad7b7b9f77';
const SIG_FIRST_C_HEX = '537a00ad7b7b9f6900a0';
const ASI_HEX = '527952799f547a00ad7c00a0637b7b75677c7b756800a077';

/**
 * Measured against the TS tier: `assert(a as K < b)` compiles to LT_HEX for
 * each K (`number` is refused instead, by the N-359 rule).
 */
const KEYWORD_TYPES = [
  'bigint', 'boolean', 'string', 'any', 'unknown', 'never', 'void',
  'object', 'symbol', 'undefined', 'null', 'this', 'true', 'false',
];

interface Comparison {
  name: string;
  text: string;
  hex: string;
  /** The Go tier refuses this spelling (measured before and after). */
  goRefuses?: true;
}

const COMPARISONS: Comparison[] = [
  { name: 'audit probe AsMin verbatim: ternary condition, checkSig after it', text: AUDIT, hex: AUDIT_HEX, goRefuses: true },
  {
    name: 'ternary condition, three parameters',
    text: src(`const m = a as bigint < b ? a : b;\n${SIG}\nconst ok = m > -1n;\nassert(m < 10n);`),
    hex: TERNARY_HEX,
    goRefuses: true,
  },
  { name: 'assert argument', text: src(`assert(a as bigint < b);${TAIL}`), hex: LT_HEX, goRefuses: true },
  { name: 'no space before `<`', text: src(`assert(a as bigint<b);${TAIL}`), hex: LT_HEX, goRefuses: true },
  { name: '`<` on the next line', text: src(`assert(a as bigint\n < b);${TAIL}`), hex: LT_HEX, goRefuses: true },
  {
    name: 'if condition',
    text: src(`if (a as bigint < b) { ${SIG} } else { assert(c > 0n); }\nassert(c > 1n);`),
    hex: IF_HEX,
    goRefuses: true,
  },
  {
    name: 'identifier type, `<` on the next line (TypeScript reads no type arguments across a line break)',
    text: src(`const m = a as Foo\n < b ? a : b;\n${SIG}\nconst ok = m > -1n;\nassert(m < 10n);`),
    hex: TERNARY_HEX,
    goRefuses: true,
  },
  { name: 'cast of a cast', text: src(`assert(a as bigint as bigint < b);${TAIL}`), hex: LT_HEX, goRefuses: true },
  { name: 'cast through unknown', text: src(`assert(a as unknown as bigint < b);${TAIL}`), hex: LT_HEX, goRefuses: true },
  { name: 'cast on both operands', text: src(`assert(a as bigint < b as bigint);${TAIL}`), hex: LT_HEX, goRefuses: true },
  { name: '`&&` and a later `>` in the same expression', text: src(`assert(a as bigint < b && c > 0n);\n${SIG}`), hex: AND_HEX, goRefuses: true },
  { name: 'no `>` anywhere after it', text: src(`${SIG}\nassert(a as bigint < b);`), hex: SIG_FIRST_HEX, goRefuses: true },
  {
    name: 'after a cast to an identifier type',
    text: src(`assert(checkSig(sig, this.pk as PubKey));\nassert(a as bigint < b);\nassert(c > 0n);`),
    hex: SIG_FIRST_C_HEX,
    goRefuses: true,
  },
  {
    name: 'no semicolons',
    text: src(`const m = a as bigint < b\nassert(checkSig(sig, this.pk))\nconst q = c > 0n ? a : b;\nassert(q > 0n);`),
    hex: ASI_HEX,
    goRefuses: true,
  },
  ...KEYWORD_TYPES.filter((k) => k !== 'bigint').map((k) => ({
    name: `keyword type \`${k}\``,
    text: src(`assert(a as ${k} < b);${TAIL}`),
    hex: LT_HEX,
  })),
];

interface Refused {
  name: string;
  text: string;
  /** The four fixed tiers refuse with the new sentence. */
  sentence: boolean;
}

const REFUSED: Refused[] = [
  {
    name: 'identifier type, ternary condition (deleted the checkSig before)',
    text: src(`const m = a as Foo < b ? a : b;\n${SIG}\nconst ok = m > -1n;\nassert(m < 10n);`),
    sentence: true,
  },
  { name: 'identifier type, assert argument', text: src(`assert(a as Foo < b);${TAIL}`), sentence: true },
  { name: 'Rúnar type `ByteString`', text: src(`assert(a as ByteString < b);${TAIL}`), sentence: true },
  { name: 'Rúnar type `PubKey`', text: src(`assert(a as PubKey < b);${TAIL}`), sentence: true },
  {
    name: 'identifier type, no semicolons',
    text: src(`const m = a as Foo < b\nassert(checkSig(sig, this.pk))\nconst q = c > 0n ? a : b;\nassert(q > 0n);`),
    sentence: true,
  },
  { name: 'identifier type, if condition', text: src(`if (a as Foo < b) { ${SIG} } else { assert(c > 0n); }\nassert(c > 1n);`), sentence: true },
  {
    name: 'declaration with an identifier type',
    text: src(`let m: Foo < b;\n${SIG}\nconst q = c > = a;\nassert(c > 0n);`),
    sentence: true,
  },
  {
    name: 'declaration with a keyword type (deleted the checkSig before)',
    text: src(`let m: bigint < b;\n${SIG}\nconst q = c > = a;\nassert(c > 0n);`),
    sentence: false,
  },
  { name: 'property type', text: `${HEAD.replace('readonly pk: PubKey;', 'readonly pk: Foo < x;')}  public unlock(sig: Sig) {\n    ${SIG}\n  }\n}\n`, sentence: false },
  { name: 'a call inside the type arguments', text: src(`const m = a as Foo < b, assert(checkSig(sig, this.pk)) > c;\nassert(c > 0n);`), sentence: true },
  { name: 'a parenthesised call inside the type arguments', text: src(`const m = a as Foo < (assert(checkSig(sig, this.pk))) > -c;\nassert(c > 0n);`), sentence: true },
  { name: 'a block inside the type arguments', text: src(`const m = a as Foo < { assert(checkSig(sig, this.pk)); } > -c;\nassert(c > 0n);`), sentence: true },
  { name: '`number` (N-359) is still refused, not skipped', text: src(`assert(a as number < b);${TAIL}`), sentence: false },
];

interface Kept {
  name: string;
  text: string;
  hex: string;
}

const KEPT: Kept[] = [
  { name: 'parenthesised cast, ternary', text: src(`const m = (a as bigint) < b ? a : b;\n${SIG}\nconst ok = m > -1n;\nassert(m < 10n);`), hex: TERNARY_HEX },
  { name: 'no cast', text: src(`assert(a < b);${TAIL}`), hex: LT_HEX },
  { name: '`as bigint >`', text: src(`assert(a as bigint > b);${TAIL}`), hex: GT_HEX },
  { name: 'cast on the right operand', text: src(`assert(a < b as bigint);${TAIL}`), hex: LT_HEX },
  { name: '`as const`', text: src(`const m = a as const;\nassert(m < b);${TAIL}`), hex: LT_HEX },
  { name: 'generic identifier type, then `>`', text: src(`assert(a as Foo<Bar> > b);${TAIL}`), hex: GT_HEX },
  { name: 'generic identifier type, then `<`', text: src(`assert(a as Foo<Bar> < b);${TAIL}`), hex: LT_HEX },
  { name: 'nested generic, spaced `> >`', text: src(`assert(a as Foo<Bar<Baz> > > b);${TAIL}`), hex: GT_HEX },
  { name: 'type arguments over several lines', text: src(`assert(a as Foo<\n  Bar,\n  Baz\n> > b);${TAIL}`), hex: GT_HEX },
  { name: '`FixedArray<bigint, 2>` after `as`', text: src(`assert(a as FixedArray<bigint, 2> > b);${TAIL}`), hex: GT_HEX },
  { name: 'object type argument', text: src(`assert(a as Foo<{x: bigint; y: bigint}> > b);${TAIL}`), hex: GT_HEX },
  { name: 'union type argument', text: src(`assert(a as Foo<A | B> > b);${TAIL}`), hex: GT_HEX },
  { name: 'tuple type argument', text: src(`assert(a as Foo<[A, B]> > b);${TAIL}`), hex: GT_HEX },
  { name: 'function type argument', text: src(`assert(a as Foo<(x: bigint) => void> > b);${TAIL}`), hex: GT_HEX },
  { name: 'string literal type argument', text: src(`assert(a as Foo<"lit"> > b);${TAIL}`), hex: GT_HEX },
  { name: 'qualified name type argument', text: src(`assert(a as Foo<A.B> > b);${TAIL}`), hex: GT_HEX },
  { name: 'array type argument', text: src(`assert(a as Foo<A[]> > b);${TAIL}`), hex: GT_HEX },
  { name: 'number type argument', text: src(`assert(a as Foo<bigint, 3> > b);${TAIL}`), hex: GT_HEX },
  { name: '`typeof` type argument', text: src(`assert(a as Foo<typeof a> > b);${TAIL}`), hex: GT_HEX },
  { name: '`keyof` type argument', text: src(`assert(a as Foo<keyof A> > b);${TAIL}`), hex: GT_HEX },
  { name: 'indexed access type argument', text: src(`assert(a as Foo<A["k"]> > b);${TAIL}`), hex: GT_HEX },
  { name: 'parenthesised type argument', text: src(`assert(a as Foo<(A | B)[]> > b);${TAIL}`), hex: GT_HEX },
  { name: 'function type argument, no parameters', text: src(`assert(a as Foo<() => void> > b);${TAIL}`), hex: GT_HEX },
  { name: 'function type argument, optional parameter', text: src(`assert(a as Foo<(x?: bigint) => void> > b);${TAIL}`), hex: GT_HEX },
  // No depth cap in any tier. The Zig tier refused this one while its bracket
  // stack was a 64-entry array.
  { name: 'tuple type argument nested 65 deep', text: src(`assert(a as Foo<${'['.repeat(65)}A${']'.repeat(65)}> > b);${TAIL}`), hex: GT_HEX },
];

/**
 * Measured after the change. Before it, the four fixed tiers emitted GT_HEX
 * (measured on the pre-fix Python parser). TS, Go and Rust emit GT_HEX unless
 * `alsoRefuse` names them: those refusals are their own, not caused here.
 */
const OVER_REFUSED: { name: string; text: string; alsoRefuse?: string[] }[] = [
  { name: 'conditional type argument', text: src(`assert(a as Foo<A extends B ? C : D> > b);${TAIL}`) },
  { name: 'function type nested in a parameter list', text: src(`assert(a as Foo<(f: (x: bigint) => void) => void> > b);${TAIL}`) },
  { name: 'object type with a method signature', text: src(`assert(a as Foo<{ m(x: bigint): void }> > b);${TAIL}`) },
  { name: 'negative literal type argument', text: src(`assert(a as Foo<-1> > b);${TAIL}`) },
  { name: 'leading `|` in a type argument', text: src(`assert(a as Foo<| A | B> > b);${TAIL}`) },
  { name: 'trailing comma in the type arguments', text: src(`assert(a as Foo<A, B,> > b);${TAIL}`) },
  { name: 'constructor type argument', text: src(`assert(a as Foo<new () => A> > b);${TAIL}`) },
  { name: 'nested parentheses', text: src(`assert(a as Foo<((A))> > b);${TAIL}`) },
  { name: 'parentheses inside parentheses in a union', text: src(`assert(a as Foo<(A | (B))> > b);${TAIL}`) },
  { name: 'parentheses inside a tuple', text: src(`assert(a as Foo<[(A | B), C]> > b);${TAIL}`) },
  { name: 'object type with a function-typed property', text: src(`assert(a as Foo<{ x: (p: A) => B }> > b);${TAIL}`) },
  { name: 'object type with a call signature', text: src(`assert(a as Foo<{ (x: A): B }> > b);${TAIL}`) },
  { name: 'import type argument', text: src(`assert(a as Foo<import('x').Y> > b);${TAIL}`) },
  // Rust refuses this since the swc 48 upgrade (85fae5e48, EmptyTypeArgumentList).
  { name: 'empty type argument list', text: src(`assert(a as Foo<> > b);${TAIL}`), alsoRefuse: ['go', 'rust'] },
  { name: 'object type with `=` in it', text: src(`assert(a as Foo<{ x: c = a }> > b);${TAIL}`), alsoRefuse: ['go', 'rust'] },
];

/**
 * Inputs that made a fixed tier loop forever before the `skipStatement`
 * change. `hung` names the tiers: measured here for the first four, taken
 * from review r1 for the last two. Each tier must answer within
 * SHORT_TIMEOUT_MS. `want` is the script, or 'refused'. With `orRefused` a
 * refusal passes too, so the case does not lock an over-acceptance in.
 */
const SHORT_TIMEOUT_MS = 20_000;
const ALL4 = 'python, ruby, zig, java';
const TERMINATES: { name: string; text: string; hung: string; want: Record<string, string>; orRefused?: true }[] = [
  {
    name: '`Foo<{ ] }>`',
    text: src(`assert(a as Foo<{ ] }> > b);${TAIL}`),
    hung: 'zig',
    want: { python: 'refused', ruby: 'refused', zig: 'refused', java: 'refused' },
  },
  {
    name: '`Foo<{ a: ( } )>`',
    text: src(`assert(a as Foo<{ a: ( } )> > b);${TAIL}`),
    hung: 'zig',
    want: { python: 'refused', ruby: 'refused', zig: 'refused', java: 'refused' },
  },
  {
    // Bracket-balanced. TS, Go and Rust refuse it; the four compiled it
    // before this item and still do (see the header).
    name: '`Foo<` + 70 `{` + 70 `}` + `>`',
    text: src(`assert(a as Foo<${'{'.repeat(70)}${'}'.repeat(70)}> > b);${TAIL}`),
    hung: 'zig',
    want: { python: GT_HEX, ruby: GT_HEX, zig: GT_HEX, java: GT_HEX },
    orRefused: true,
  },
  {
    name: '`Foo<[ }`',
    text: src(`assert(a as Foo<[ } > b);${TAIL}`),
    hung: ALL4,
    want: { python: 'refused', ruby: 'refused', zig: 'refused', java: 'refused' },
  },
  {
    name: '`Foo<(}`',
    text: src(`assert(a as Foo<(} > b);${TAIL}`),
    hung: ALL4,
    want: { python: 'refused', ruby: 'refused', zig: 'refused', java: 'refused' },
  },
  {
    name: '`Foo<{ a; } }`',
    text: src(`assert(a as Foo<{ a; } } > b);${TAIL}`),
    hung: ALL4,
    want: { python: 'refused', ruby: 'refused', zig: 'refused', java: 'refused' },
  },
];

/**
 * A `}` that closes nothing, no type involved. All seven tiers refuse, and
 * the four fixed tiers say `Declaration or statement expected`.
 */
const STRAY_BRACE: { name: string; text: string }[] = [
  { name: 'in a method body', text: src(`assert(a > b);\n}${TAIL}`) },
  { name: 'after the class', text: `${src(`assert(a > b);${TAIL}`)}}\n` },
  { name: 'before the class', text: `}\n${src(`assert(a > b);${TAIL}`)}` },
];
const STRAY_DIAG = /Declaration or statement expected/;

/**
 * KNOWN OPEN, not fixed here: `as` precedence (see the header). Measured
 * after the change. Before it, all seven tiers refused both.
 */
const KNOWN_OPEN: { name: string; text: string; want: Record<string, string> }[] = [
  {
    name: '`const ok = a as bigint < b as bigint - c`',
    text: src(`const ok = a as bigint < b as bigint - c;\n${SIG}\nassert(ok);`),
    want: {
      ts: 'refused', go: 'refused', rust: 'refused',
      python: '949f7c00ad', ruby: '949f7c00ad', java: '949f7c00ad', // ok = a < (b - c)
      zig: '7b7b9f7c8f7b00ad7c77', // ok = a < b, then `-c` evaluated and dropped
    },
  },
  {
    name: '`assert(a as bigint < b as bigint - c)`',
    text: src(`assert(a as bigint < b as bigint - c);${TAIL}`),
    want: {
      ts: 'refused', go: 'refused', rust: 'refused', zig: 'refused',
      python: '7b7b5279949f697c00ad00a0', ruby: '7b7b5279949f697c00ad00a0', java: '7b7b5279949f697c00ad00a0',
    },
  },
];

const TIERS = buildSourceTiers();
const FIXED = ['python', 'ruby', 'zig', 'java'];

let dir = '';
let seq = 0;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'f0037-as-cast-'));
});
function put(text: string): string {
  const d = mkdtempSync(join(dir, `c${seq++}-`));
  const p = join(d, 'AsMin.runar.ts');
  writeFileSync(p, text);
  return p;
}

const lastLine = (s: string) => s.trim().split('\n').pop()!.trim();
const flat = (s: string) => s.replace(/\s+/g, ' ');

/**
 * 'HANG' when the tier is still running after SHORT_TIMEOUT_MS, else
 * 'refused' or the script. The harness kills a child at its timeout and
 * throws `BrokenTier`; any other `BrokenTier` is rethrown.
 */
function answer(tierId: string, path: string, short: boolean): { out: string; diag: string } {
  const tier = TIERS.find((x) => x.id === tierId)!;
  try {
    const r = judge(short ? { ...tier, timeoutMs: SHORT_TIMEOUT_MS } : tier, path);
    return { out: r.verdict === 'accepted' ? lastLine(r.diag) : 'refused', diag: flat(r.diag) };
  } catch (e) {
    if (e instanceof BrokenTier && /ETIMEDOUT|killed by/.test(e.message)) return { out: 'HANG', diag: '' };
    throw e;
  }
}

/** The script hex when the tier compiled, else a `REFUSED: ...` string. */
function script(tierId: string, path: string): string {
  const r = judge(TIERS.find((x) => x.id === tierId)!, path);
  return r.verdict === 'accepted' ? lastLine(r.diag) : `REFUSED: ${flat(r.diag).slice(-200)}`;
}

describe('F-0037: `<` after a type on .runar.ts — seven tiers', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of COMPARISONS) {
    it(`is a comparison: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      const want: Record<string, string> = {};
      for (const tier of TIERS) {
        const s = script(tier.id, path);
        if (tier.id === 'go' && c.goRefuses) {
          got.go = /^REFUSED: .*syntax error at line \d+: unparseable/.test(s) ? 'refused' : s;
          want.go = 'refused';
        } else {
          got[tier.id] = s;
          want[tier.id] = c.hex;
        }
      }
      expect(got).toEqual(want);
    }, 900_000);
  }

  for (const c of REFUSED) {
    it(`refused by every tier: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const r = judge(tier, path);
        if (r.verdict !== 'rejected') got[tier.id] = `ACCEPTED: ${lastLine(r.diag)}`;
        else if (c.sentence && FIXED.includes(tier.id) && !DIAG.test(flat(r.diag))) {
          got[tier.id] = `refused with another diagnostic: ${flat(r.diag).slice(-200)}`;
        } else got[tier.id] = 'refused';
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, 'refused'])));
    }, 900_000);
  }

  for (const c of KEPT) {
    it(`keeps its pre-fix script on every tier: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) got[tier.id] = script(tier.id, path);
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, c.hex])));
    }, 900_000);
  }

  for (const c of OVER_REFUSED) {
    it(`recorded over-refusal, the four fixed tiers refuse: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const s = script(tier.id, path);
        got[tier.id] = s.startsWith('REFUSED: ') ? 'refused' : s;
      }
      const refuses = [...FIXED, ...(c.alsoRefuse ?? [])];
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, refuses.includes(x.id) ? 'refused' : GT_HEX])));
    }, 900_000);
  }

  for (const c of TERMINATES) {
    it(`terminates on the four fixed tiers (hung before on ${c.hung}): ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const id of FIXED) {
        const out = answer(id, path, true).out;
        got[id] = c.orRefused && out === 'refused' ? c.want[id]! : out;
      }
      expect(got).toEqual(c.want);
    }, 900_000);
  }

  for (const c of STRAY_BRACE) {
    it(`a stray \`}\` is refused by every tier, and none hangs: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) {
        const fixed = FIXED.includes(tier.id);
        const r = answer(tier.id, path, fixed);
        got[tier.id] = fixed && r.out === 'refused' && !STRAY_DIAG.test(r.diag)
          ? `refused with another diagnostic: ${r.diag.slice(-200)}`
          : r.out;
      }
      expect(got).toEqual(Object.fromEntries(TIERS.map((x) => [x.id, 'refused'])));
    }, 900_000);
  }

  for (const c of KNOWN_OPEN) {
    it(`KNOWN OPEN (\`as\` precedence, not fixed here), split as recorded: ${c.name}`, () => {
      const path = put(c.text);
      const got: Record<string, string> = {};
      for (const tier of TIERS) got[tier.id] = answer(tier.id, path, false).out;
      expect(got).toEqual(c.want);
    }, 900_000);
  }
});
