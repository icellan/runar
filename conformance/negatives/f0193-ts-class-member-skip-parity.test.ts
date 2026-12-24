import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALL_TIER_IDS, BrokenTier, Tier, buildSourceTiers, compileHex, judge } from './tier-harness.js';
import { isCiEnv } from '../env.js';

/**
 * F-0193 + F-0255 — `.runar.ts` class members the Rúnar language does not
 * use (get/set accessors, `async`/`override`/generator markers, optional and
 * untyped properties) are handled the same way by all seven tiers, and no
 * such member can delete or create a spending path.
 *
 * F-0193 (CL-BUG-181). The Python, Ruby, Zig and Java tiers parse `.runar.ts`
 * by hand. A member they did not recognise went to `skipToNextMember`, which
 * stopped only at a `;` outside braces, or at a `}` that closed nothing. A
 * getter `get k(): T { return x; }` has its `;` inside braces, and its `}`
 * brings the count back to zero without closing the class, so the skip ran
 * on through every later member up to the class's own `}`. On the audit
 * shape `Skip2.runar.ts` (getter between `unlock` and `recover`):
 *   - TS, Go, Rust:              76009c637500ac67519d00ac68 (both paths)
 *   - Python, Ruby, Zig, Java:   00ac (`recover` silently gone)
 * A getter before the only public method made those four refuse with "no
 * public methods". The same swallow followed `async`/`override` before a
 * method name, a generator `*`, `readonly x?: T`, an untyped `x = 1n`
 * without a `;`, and `static k: T = v` without a `;`.
 *
 * F-0255 (CL-BUG-143). The Go and Rust tiers took get/set accessors for
 * ordinary methods. `public get open() { assert(true); }` became a second
 * spending entry point (Go and Rust: 76009c637500ac67519d5168, an OP_TRUE
 * arm that anyone can spend), and a private getter became a helper that
 * `this.k()` could call, which TS refuses.
 *
 * The rule, set by the TS reference (ts-morph `getMethods()` returns no
 * accessors) and applied in all seven tiers:
 *   - a get/set accessor is not a contract method. It is ignored: never a
 *     spending entry point, never a helper, and never the end of parsing;
 *   - EXCEPT a get/set accessor marked `public` is REFUSED in all seven tiers
 *     (TS included). The TS reference used to drop it silently. An author
 *     who writes `public set recover(...) { assert(checkSig(...)); }` means a
 *     spending path, and a silent drop of a spending path is the F-0193
 *     harm. The brief allowed refusing here when every tier agrees;
 *   - `async`, `override` and the generator `*` do not change a method: it
 *     stays a method with its own visibility (TS keeps them);
 *   - `x?: T` and `x!: T` are the property `x: T`;
 *   - a property with no type (`x = 1n`, `x;`, or `x` alone) is refused;
 *   - `static` properties are still dropped by the four hand-written parsers
 *     (pre-existing; TS keeps them as properties, see below), but parsed
 *     exactly, so the next member is never consumed;
 *   - any other unrecognised member is refused with a located error, and
 *     the skip after it stops at the end of that one member.
 *
 * What this proves, per case, with constant folding ON and OFF:
 *   - `TWO_PATHS`: each of the seven tiers emits the same script as the
 *     control without the extra member (`Skip`: the one public method); for the stateless cases that is
 *     the pinned 76009c637500ac67519d00ac68 (both public methods present);
 *   - the Escrow artifact lists both public methods in its ABI, in every tier;
 *   - `REFUSED`: all seven tiers refuse, and where a case names a diagnostic,
 *     every tier prints it.
 *
 * What it does NOT prove:
 *   - execution: it compares scripts and ABIs only;
 *   - other member shapes: index signatures (`[k: string]: any`) are
 *     compiled by TS, Go and Rust and refused by the four hand-written
 *     parsers (unchanged, recorded in the report). `static` properties read
 *     through `this.k` compile on TS, Go and Rust and are refused by the four
 *     (fail-closed, unchanged). Computed (`[k](...)`), string-literal
 *     (`'refund'(...)`) and `#private` member names are refused by the four
 *     hand-written parsers and compiled by TS and Go (and Rust for `#x`);
 *     not covered here. Before this change the four dropped every later
 *     member after a computed name (`00ac`);
 *   - the other eight surfaces (`.runar.sol`, `.runar.go`, ...).
 */

const HEAD = `import { SmartContract, assert, checkSig } from "runar-lang";
import type { PubKey, Sig } from "runar-lang";
export class Escrow extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
`;
const RELEASE = '  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n';
const REFUND = '  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n';

/** `release` + `refund`, both present: measured on all seven tiers, fold ON and OFF. */
const TWO_HEX = '76009c637500ac67519d00ac68';

/** Escrow with `extra` placed between `release` and `refund`. */
function between(extra: string, refund = REFUND): string {
  return `${HEAD}${RELEASE}${extra}${refund}}\n`;
}
const CONTROL = between('');

/** CL-BUG-181's `Skip2.runar.ts`, verbatim. */
const SKIP2 = `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class Skip2 extends SmartContract {
  readonly owner: PubKey;
  readonly backup: PubKey;
  constructor(owner: PubKey, backup: PubKey) { super(owner, backup); this.owner = owner; this.backup = backup; }

  public unlock(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }

  get ownerKey(): PubKey { return this.owner; }

  public recover(sig: Sig) {
    assert(checkSig(sig, this.backup));
  }
}
`;

/** CL-BUG-181's `Skip.runar.ts`, verbatim: a getter before the ONLY public method. */
const SKIP1 = `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class Skip extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }

  get ownerKey(): PubKey { return this.owner; }

  public unlock(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
`;
const SKIP1_CONTROL = SKIP1.replace('  get ownerKey(): PubKey { return this.owner; }\n', '');

const STATEFUL_HEAD = `import { StatefulSmartContract, assert, checkSig } from "runar-lang";
import type { PubKey, Sig } from "runar-lang";
export class Ctr extends StatefulSmartContract {
  count: bigint;
  readonly a: PubKey;
  constructor(count: bigint, a: PubKey) { super(count, a); this.count = count; this.a = a; }
  public inc(sig: Sig) { assert(checkSig(sig, this.a)); this.count = this.count + 1n; }
`;
const STATEFUL_TAIL = '  public reset(sig: Sig) { assert(checkSig(sig, this.a)); this.count = 0n; }\n}\n';
const STATEFUL_CONTROL = `${STATEFUL_HEAD}${STATEFUL_TAIL}`;

interface Same {
  name: string;
  text: string;
  /** The source the case must compile to the same script as. */
  control: string;
  /** Pinned script, when the control is the stateless Escrow. */
  hex?: string;
}

const TWO_PATHS: Same[] = [
  { name: 'audit probe Skip2 verbatim: getter between two public methods', text: SKIP2, control: CONTROL, hex: TWO_HEX },
  { name: 'audit probe Skip verbatim: getter before the only public method', text: SKIP1, control: SKIP1_CONTROL },
  { name: 'Escrow: `get parties()` between release and refund', text: between('  get parties(): PubKey { return this.a; }\n'), control: CONTROL, hex: TWO_HEX },
  {
    name: 'getter before both public methods',
    text: `${HEAD}  get parties(): PubKey { return this.a; }\n${RELEASE}${REFUND}}\n`,
    control: CONTROL,
    hex: TWO_HEX,
  },
  { name: 'setter between', text: between('  set parties(v: PubKey) { }\n'), control: CONTROL, hex: TWO_HEX },
  { name: 'getter + setter pair', text: between('  get p(): bigint { return 1n; }\n  set p(v: bigint) { }\n'), control: CONTROL, hex: TWO_HEX },
  {
    name: 'getter body with `;` and nested braces',
    text: between('  get parties(): bigint { const x = 1n; if (x > 0n) { return x; } else { return 2n; } }\n'),
    control: CONTROL,
    hex: TWO_HEX,
  },
  {
    name: 'getter with an object-type return',
    text: between('  get k(): { x: bigint; y: bigint } { return { x: 1n, y: 2n }; }\n'),
    control: CONTROL,
    hex: TWO_HEX,
  },
  { name: 'getter with no body', text: between('  get k(): bigint;\n'), control: CONTROL, hex: TWO_HEX },
  { name: 'static getter', text: between('  static get k(): bigint { return 1n; }\n'), control: CONTROL, hex: TWO_HEX },
  { name: 'private getter', text: between('  private get k(): bigint { return 1n; }\n'), control: CONTROL, hex: TWO_HEX },
  { name: '`async` public method', text: between('', REFUND.replace('public ', 'public async ')), control: CONTROL, hex: TWO_HEX },
  { name: '`override` public method', text: between('', REFUND.replace('public ', 'public override ')), control: CONTROL, hex: TWO_HEX },
  { name: '`override async` public method', text: between('', REFUND.replace('public ', 'public override async ')), control: CONTROL, hex: TWO_HEX },
  { name: 'generator public method', text: between('', REFUND.replace('public ', 'public *')), control: CONTROL, hex: TWO_HEX },
  { name: 'async generator public method', text: between('', REFUND.replace('public ', 'public async *')), control: CONTROL, hex: TWO_HEX },
  { name: 'a public method named `get`', text: between('', '  public get(sig: Sig) { assert(checkSig(sig, this.b)); }\n'), control: CONTROL, hex: TWO_HEX },
  { name: 'static readonly property', text: between('  static readonly k: bigint = 1n;\n'), control: CONTROL, hex: TWO_HEX },
  { name: 'static readonly property, no `;`', text: between('  static readonly k: bigint = 1n\n'), control: CONTROL, hex: TWO_HEX },
  { name: 'readonly optional property `b?:`', text: CONTROL.replace('readonly b: PubKey;', 'readonly b?: PubKey;'), control: CONTROL, hex: TWO_HEX },
  { name: 'readonly definite property `b!:`', text: CONTROL.replace('readonly b: PubKey;', 'readonly b!: PubKey;'), control: CONTROL, hex: TWO_HEX },
  {
    name: 'stateful: getter between two public methods',
    text: `${STATEFUL_HEAD}  get current(): bigint { return this.count; }\n${STATEFUL_TAIL}`,
    control: STATEFUL_CONTROL,
  },
];

const PUBLIC_ACCESSOR = /is declared public: a get\/set accessor is not a contract method/;
const NO_TYPE = /must have an explicit type annotation/i;

interface Refused {
  name: string;
  text: string;
  diag?: RegExp;
}

const REFUSED: Refused[] = [
  { name: '`public get` (Go/Rust: OP_TRUE arm)', text: between('  public get open() { assert(true); }\n'), diag: PUBLIC_ACCESSOR },
  { name: '`public set`', text: between('  public set open(v: bigint) { assert(v > 0n); }\n'), diag: PUBLIC_ACCESSOR },
  { name: '`public static get`', text: between('  public static get k(): bigint { return 1n; }\n'), diag: /accessor 'k' is declared public: a get\/set accessor is not a contract method/ },
  { name: '`public get` with a return type', text: between('  public get open(): boolean { return true; }\n'), diag: PUBLIC_ACCESSOR },
  { name: 'untyped property with `;`', text: between('  c = 5n;\n'), diag: NO_TYPE },
  { name: 'untyped property, no `;`', text: between('  c = 5n\n'), diag: NO_TYPE },
  { name: 'static untyped property, no `;`', text: between('  static k = 7n\n'), diag: NO_TYPE },
  { name: 'getter read as a property', text: between('  get k(): PubKey { return this.b; }\n', '  public refund(sig: Sig) { assert(checkSig(sig, this.k)); }\n') },
  { name: 'getter called as a method', text: between('  get k(): PubKey { return this.b; }\n', '  public refund(sig: Sig) { assert(checkSig(sig, this.k())); }\n') },
  { name: '@sighash on a getter', text: between('  /** @sighash ALL|FORKID */\n  get k(): PubKey { return this.b; }\n') },
];

/**
 * Review round 2 (REVISE, findings A, B, C). Each member is placed between
 * `release` and `refund`, and again before `release`. Expected per tier:
 * the control's script, or a refusal; never a compile that differs.
 *   A: a body-less accessor with a return type and no `;`. The accessor
 *      skipper read on into the next member and took its body (`00ac` in the
 *      four hand-written tiers; before `release`, a HEAD refusal had become
 *      a silent drop).
 *   B: a getter whose return type has an object type after `keyof`, `is` or
 *      `readonly`, with an empty body: the type's `{...}` was taken for the
 *      body and the real body's `}` closed the class.
 *   C: a method with a string, computed or numeric name and an empty body:
 *      the member loop skipped its tokens silently and its `}` closed the
 *      class (Python, Ruby, Java).
 *   D: junk after an accessor body, and a member keyword right after a
 *      return type on the same line.
 */
const MIXED_MEMBERS: Array<[string, string]> = [
  ['A: `get k(): bigint` with no `;`', '  get k(): bigint\n'],
  ['A: `set k(v: bigint): void` with no `;`', '  set k(v: bigint): void\n'],
  ['A: `static get k(): bigint` with no `;`', '  static get k(): bigint\n'],
  ['A: `get k(): PubKey` with no `;`', '  get k(): PubKey\n'],
  ['A: `get k()` with no type and no `;`', '  get k()\n'],
  ['A: multi-line union return, no `;`', '  get k(): bigint\n    | ByteString\n'],
  ['B: `keyof { ... }` return, empty body', '  get k(): keyof { a: bigint } { }\n'],
  ['B: `this is { ... }` return, empty body', '  get k(): this is { a: PubKey } { }\n'],
  ['B: `readonly { ... }[]` return, empty body', '  get k(): readonly { a: bigint }[] { }\n'],
  ['B: `keyof { ... }` return, `;`-only body', '  get k(): keyof { a: bigint } { ; }\n'],
  ["C: `'x'() { }`", "  'x'() { }\n"],
  ["C: `['x']() { }`", "  ['x']() { }\n"],
  ['C: `0() { }`', '  0() { }\n'],
  ['C: `1n() { }`', '  1n() { }\n'],
  ["C: `*'x'() { }`", "  *'x'() { }\n"],
  ["C: `*['x']() { }`", "  *['x']() { }\n"],
  ["C: `private 'x'() { }`", "  private 'x'() { }\n"],
  ["C: `'constructor'() { }`", "  'constructor'() { }\n"],
  ['D: a second `{ }` after a getter body', '  get k(): bigint { return 1n; } { }\n'],
  ['D: `public` right after a return type', '  get k(): bigint public\n'],
];

const MIXED: Same[] = MIXED_MEMBERS.flatMap(([name, member]) => [
  { name: `${name}, between`, text: between(member), control: CONTROL },
  { name: `${name}, before`, text: `${HEAD}${member}${RELEASE}${REFUND}}\n`, control: CONTROL },
]);
MIXED.push({
  name: "C: `'x'() { }` in a stateful contract",
  text: `${STATEFUL_HEAD}  'x'() { }\n${STATEFUL_TAIL}`,
  control: STATEFUL_CONTROL,
});

/**
 * Review round 3 (finding X1): a `public` member typed INSIDE an accessor's
 * brackets (body, parameter list, object-type or tuple return type). TS, Go
 * and Rust refuse these files; Python, Ruby, Zig and Java skipped the
 * brackets by counting them and silently lost `refund` (`00ac`, [release]).
 * They now refuse `public` / `private` / `protected` followed by a name or
 * `*` inside an accessor's brackets. The X1 controls are property keys
 * named `public`, which must still compile like TS.
 */
const X1_OPEN_CLOSE: Array<[string, string, string]> = [
  ['getter body', '  get k(): bigint { return 1n;\n', '  }\n'],
  ['empty getter body', '  get k(): bigint {\n', '  }\n'],
  ['setter body', '  set k(v: bigint) {\n', '  }\n'],
  ['`private get` body', '  private get k(): bigint {\n', '  }\n'],
  ['parameter list', '  get k(\n', '  ) { }\n'],
  ['object-type return', '  get k(): {\n', '  } { }\n'],
  ['tuple return', '  get k(): [\n', '  ] { }\n'],
];
for (const [where, open, close] of X1_OPEN_CLOSE) {
  MIXED.push({ name: `X1: \`refund\` inside the accessor's ${where}`, text: `${HEAD}${RELEASE}${open}${REFUND}${close}}\n`, control: CONTROL });
}
MIXED.push({
  name: 'X1: `reset` inside a getter body, stateful',
  text: `${STATEFUL_HEAD}  get current(): bigint { return this.count;\n${STATEFUL_TAIL.replace(/}\n$/, '  }\n}\n')}`,
  control: STATEFUL_CONTROL,
});
TWO_PATHS.push(
  { name: 'X1 control: `{ public: 1n }` and `o.public` in a getter body', text: between('  get k(): bigint { const o = { public: 1n }; return o.public; }\n'), control: CONTROL, hex: TWO_HEX },
);

const DIR = mkdtempSync(join(tmpdir(), 'f0193-member-skip-'));
let counter = 0;
function write(text: string): string {
  const p = join(DIR, `C${counter++}.runar.ts`);
  writeFileSync(p, text);
  return p;
}

function withFold(tier: Tier, foldOn: boolean): Tier {
  if (foldOn) return tier;
  return { ...tier, argsFor: (s) => [...tier.argsFor(s), '--disable-constant-folding'] };
}

const TIERS = buildSourceTiers();
const available = TIERS.filter((t) => t.cmd !== null);

describe('F-0193 / F-0255: .runar.ts class members never drop or add a spending path (7 tiers)', () => {
  it('the matrix names all seven tiers', () => {
    expect(TIERS.map((t) => t.id).sort()).toEqual([...ALL_TIER_IDS].sort());
  });

  it('every tier is built (strict in CI, ">=2" locally)', () => {
    const missing = TIERS.filter((t) => t.cmd === null).map((t) => t.id);
    if (isCiEnv(process.env)) expect(missing).toEqual([]);
    expect(available.length).toBeGreaterThanOrEqual(2);
  });

  for (const foldOn of [true, false]) {
    const fold = foldOn ? 'fold ON' : 'fold OFF';
    for (const c of TWO_PATHS) {
      it(`${fold}: ${c.name}: same script as the control, in every tier`, () => {
        const src = write(c.text);
        const ctl = write(c.control);
        const got: Record<string, string> = {};
        const want: Record<string, string> = {};
        for (const t of available) {
          const tier = withFold(t, foldOn);
          want[t.id] = compileHex(tier, ctl);
          let hex: string;
          try {
            hex = compileHex(tier, src);
          } catch (e) {
            if (e instanceof BrokenTier && /exited [1-9]/.test(e.message)) hex = `REFUSED: ${e.message.slice(0, 300)}`;
            else throw e;
          }
          got[t.id] = hex;
        }
        expect(got).toEqual(want);
        expect(new Set(Object.values(want)).size).toBe(1);
        if (c.hex !== undefined) expect(Object.values(want)[0]).toBe(c.hex);
      });
    }
    for (const c of MIXED) {
      it(`${fold}: ${c.name}: the control's script or a refusal, in every tier`, () => {
        const src = write(c.text);
        const ctl = write(c.control);
        const got: Record<string, string> = {};
        for (const t of available) {
          const tier = withFold(t, foldOn);
          const want = compileHex(tier, ctl);
          const { verdict } = judge(tier, src);
          got[t.id] = verdict === 'rejected' ? 'ok' : compileHex(tier, src) === want ? 'ok' : 'DIFFERENT SCRIPT';
        }
        expect(got).toEqual(Object.fromEntries(available.map((t) => [t.id, 'ok'])));
      });
    }
    for (const c of REFUSED) {
      it(`${fold}: ${c.name}: refused by every tier`, () => {
        const src = write(c.text);
        const got: Record<string, string> = {};
        for (const t of available) {
          const { verdict, diag } = judge(withFold(t, foldOn), src);
          if (verdict === 'accepted') got[t.id] = `ACCEPTED: ${diag.slice(-200)}`;
          else if (c.diag !== undefined && !c.diag.test(diag)) got[t.id] = `WRONG DIAGNOSTIC: ${diag.slice(0, 300)}`;
          else got[t.id] = 'refused';
        }
        expect(got).toEqual(Object.fromEntries(available.map((t) => [t.id, 'refused'])));
      });
    }
  }
});

// ---------------------------------------------------------------------------
// ABI: the Escrow artifact lists BOTH public methods in every tier.
// Argv per tier as in artifact-flag-parity.test.ts (N-139).
// ---------------------------------------------------------------------------

function artifactArgs(tier: Tier, src: string): { args: string[]; file: string | null } {
  switch (tier.id) {
    case 'ts':
      return { args: [src, '-o', mkdtempSync(join(DIR, 'ts-'))], file: 'dir' };
    case 'zig':
      return { args: ['compile', src], file: null };
    case 'java':
      return { args: ['--source', src, '--emit-artifact', join(mkdtempSync(join(DIR, 'java-')), 'a.json')], file: 'file' };
    default:
      return { args: ['--source', src], file: null };
  }
}

describe('F-0193: the Escrow ABI lists release and refund in every tier', () => {
  for (const tier of available) {
    it(`${tier.id}: public methods of Escrow with a getter between them`, () => {
      const src = write(between('  get parties(): PubKey { return this.a; }\n'));
      const { args, file } = artifactArgs(tier, src);
      const argv = [...tier.prefix, ...args];
      const res = spawnSync(tier.cmd!, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024 });
      if (res.error || res.signal !== null) throw new BrokenTier(`${tier.id}: could not run`);
      expect(res.status, `${res.stderr}`).toBe(0);
      let text = res.stdout ?? '';
      if (file === 'dir') {
        const dir = args[2]!;
        const jsons = readdirSync(dir).filter((f) => f.endsWith('.json'));
        text = readFileSync(join(dir, jsons[0]!), 'utf8');
      } else if (file === 'file') {
        text = readFileSync(args[3]!, 'utf8');
      }
      const art = JSON.parse(text) as { abi: { methods: Array<{ name: string; isPublic: boolean }> } };
      expect(art.abi.methods.filter((m) => m.isPublic).map((m) => m.name)).toEqual(['release', 'refund']);
    });
  }
});

// ---------------------------------------------------------------------------
// Never fewer public methods than TS (review round 2). For every case above,
// in every tier and fold mode: a tier may refuse, but a tier that compiles
// must list at least the public methods the TS reference lists, and when TS
// refuses, no other tier may compile a script with fewer public methods
// than the case's control.
// ---------------------------------------------------------------------------

type Outcome = { refused: true } | { refused: false; script: string; publics: string[] };

function outcome(tier: Tier, src: string, foldOn: boolean): Outcome {
  const { args, file } = artifactArgs(tier, src);
  const argv = [...tier.prefix, ...args, ...(foldOn ? [] : ['--disable-constant-folding'])];
  const res = spawnSync(tier.cmd!, argv, { cwd: tier.cwd, encoding: 'utf-8', timeout: tier.timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  if (res.error || res.signal !== null) throw new BrokenTier(`${tier.id}: could not run`);
  if (res.status !== 0) {
    if (`${res.stderr}${res.stdout}`.trim() === '') throw new BrokenTier(`${tier.id}: silent non-zero exit`);
    return { refused: true };
  }
  let text = res.stdout ?? '';
  if (file === 'dir') {
    const dir = args[2]!;
    text = readFileSync(join(dir, readdirSync(dir).filter((f) => f.endsWith('.json'))[0]!), 'utf8');
  } else if (file === 'file') {
    text = readFileSync(args[3]!, 'utf8');
  }
  const art = JSON.parse(text) as { script: string; abi: { methods: Array<{ name: string; isPublic: boolean }> } };
  return { refused: false, script: art.script, publics: art.abi.methods.filter((m) => m.isPublic).map((m) => m.name) };
}

const ALL_CASES: Array<{ name: string; text: string; control: string }> = [
  ...TWO_PATHS,
  ...MIXED,
  ...REFUSED.map((c) => ({ name: c.name, text: c.text, control: CONTROL })),
];

describe('F-0193: no tier ever compiles fewer public methods than TS', () => {
  const ts = available.find((t) => t.id === 'ts');
  for (const foldOn of [true, false]) {
    for (const c of ALL_CASES) {
      it(`${foldOn ? 'fold ON' : 'fold OFF'}: ${c.name}`, () => {
        if (ts === undefined) throw new BrokenTier('the TS reference tier is not available');
        const src = write(c.text);
        const ref = outcome(ts, src, foldOn);
        const floor = ref.refused ? outcome(ts, write(c.control), foldOn) : ref;
        if (floor.refused) throw new Error(`TS refuses the control of ${c.name}`);
        const fewer: Record<string, string[]> = {};
        for (const t of available) {
          const o = outcome(t, src, foldOn);
          if (o.refused) continue;
          const missing = floor.publics.filter((m) => !o.publics.includes(m));
          if (missing.length > 0) fewer[t.id] = missing;
        }
        expect(fewer).toEqual({});
      });
    }
  }
});
