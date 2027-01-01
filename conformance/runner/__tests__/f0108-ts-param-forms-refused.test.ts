import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { runParseOnly, type CompilerId, type ParseOnlyResult } from '../runner.js';

// ---------------------------------------------------------------------------
// F-0108: `.runar.ts` parameter forms outside the Rúnar subset are REFUSED
// ---------------------------------------------------------------------------
//
// spec/grammar.md §7 defines `Parameter = Identifier ':' Type` and says default
// values, rest parameters and destructuring are disallowed. Several tiers
// nevertheless accepted these forms and silently normalised them:
//
//   - `a: bigint = 5n`   (default)       accepted by ts, go; initializer dropped
//   - `a?: bigint`       (optional)      accepted by ALL seven; `?` dropped
//   - `...a: bigint`     (rest)          accepted by ts; go DROPPED the param
//   - `{ a }: bigint`    (binding)       accepted by ts; go DROPPED the param
//   - `constructor(readonly x: bigint)` (parameter property) accepted by all
//     seven; the modifier was skipped
//   - `f(...xs)`         (call spread)   rust parsed it as `f(xs)`
//
// Each reshapes the method ABI (or the constructor) relative to what the author
// wrote, with no diagnostic. These tests run every tier's real `--parse-only`
// driver (the same nine drivers the parser-only matrix uses) over a small set
// of sources that are valid Rúnar EXCEPT for the one construct under test, and
// require every tier to refuse each one for a parse-level reason.
//
// What this proves: each of the seven `.runar.ts` frontends refuses each listed
// form (including the edges pinned after review: protected/override modifiers,
// ctor `?`, private-method params, a bare trailing modifier, a `this` param, a
// parameter decorator, and spread inside `asm(...)` / `push(...)`), and still
// accepts the plain controls next to them. What it does NOT prove: anything
// about the other eight surface formats, or about the class-member forms of
// CL-GAP-260 (accessors, bodiless signatures, async/generator/override) —
// those are tracked separately and are not asserted here. The invalid sources
// live inline in this file; nothing is added under conformance/tests/.

const REPO_ROOT = resolve(__dirname, '../../..');

const ALL_TIERS: CompilerId[] = ['ts', 'go', 'rust', 'python', 'zig', 'ruby', 'java'];

const TIER_TIMEOUT_MS = 600_000;

function contract(name: string, ctor: string, method: string): string {
  return `import { SmartContract, assert } from 'runar-lang';

export class ${name} extends SmartContract {
  readonly x: bigint;

  ${ctor}

  ${method}
}
`;
}

const PLAIN_CTOR = 'constructor(x: bigint) { super(x); this.x = x; }';
const PLAIN_METHOD = 'public unlock(a: bigint) { assert(a == this.x); }';

/**
 * A refusal must be a real parse diagnostic. Without this, a tier that failed
 * for an unrelated reason (missing file, crashed JVM, wrong cwd) would be
 * counted as "refused". The alternation covers both the construct-specific
 * diagnostics added for F-0108 and the generic token errors with which the
 * hand-written tiers already rejected default/rest/binding syntax.
 */
const PARSE_REFUSAL =
  /default|optional|rest param|parameter propert|modifier|destructur|binding pattern|spread|Unsupported parameter pattern|expected '[^']+', got|expected rparen|expected lbrace|unexpected token|explicit type annotation|'this' parameter|decorator|must be an object literal|must be a literal value|unexpected character|Unexpected { got/i;
const NOT_A_PARSE_ERROR = /ENOENT|No such file|Exception in thread|command not found/i;

interface RefusalCase {
  name: string;
  source: string;
}

const CASES: RefusalCase[] = [
  {
    // CX-BUG-027's testable assertion: an explicitly typed default parameter.
    name: 'MethodDefaultParam',
    source: contract('MethodDefaultParam', PLAIN_CTOR, 'public unlock(a: bigint = 5n) { assert(a == this.x); }'),
  },
  {
    name: 'CtorDefaultParam',
    source: contract('CtorDefaultParam', 'constructor(x: bigint = 5n) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    name: 'OptionalParam',
    source: contract('OptionalParam', PLAIN_CTOR, 'public unlock(a?: bigint) { assert(a == this.x); }'),
  },
  {
    name: 'RestParam',
    source: contract('RestParam', PLAIN_CTOR, 'public unlock(...a: bigint) { assert(a == this.x); }'),
  },
  {
    // The field is declared AND assigned, so only the modifier is wrong: the
    // validator's "does not initialise any property" check cannot be what
    // refuses this source.
    name: 'CtorReadonlyParamProp',
    source: contract('CtorReadonlyParamProp', 'constructor(readonly x: bigint) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    name: 'CtorPublicParamProp',
    source: contract('CtorPublicParamProp', 'constructor(public x: bigint) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    name: 'CtorPrivateParamProp',
    source: contract('CtorPrivateParamProp', 'constructor(private x: bigint) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    name: 'ObjectBindingParam',
    source: contract('ObjectBindingParam', PLAIN_CTOR, 'public unlock({ a }: bigint) { assert(a == this.x); }'),
  },
  {
    name: 'ArrayBindingParam',
    source: contract('ArrayBindingParam', PLAIN_CTOR, 'public unlock([a]: bigint) { assert(a == this.x); }'),
  },
  {
    name: 'CallSpread',
    source: contract('CallSpread', PLAIN_CTOR, 'public unlock(a: bigint) { assert(max(...a, this.x) == a); }'),
  },
  // --- Edges pinned after the F-0108 review --------------------------------
  {
    name: 'CtorProtectedParamProp',
    source: contract('CtorProtectedParamProp', 'constructor(protected x: bigint) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    // `override` as a MODIFIER is refused; `override` as a parameter NAME is
    // valid (see the OverrideNamedParam control below).
    name: 'CtorOverrideParamProp',
    source: contract('CtorOverrideParamProp', 'constructor(override x: bigint) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    name: 'CtorOptionalParam',
    source: contract('CtorOptionalParam', 'constructor(x?: bigint) { super(x); this.x = x; }', PLAIN_METHOD),
  },
  {
    name: 'PrivateMethodDefaultParam',
    source: contract('PrivateMethodDefaultParam', PLAIN_CTOR,
      'private h(a: bigint = 1n): bigint { return a; }\n  public unlock(a: bigint) { assert(this.h(a) == this.x); }'),
  },
  {
    name: 'PrivateMethodOptionalParam',
    source: contract('PrivateMethodOptionalParam', PLAIN_CTOR,
      'private h(a?: bigint): bigint { return a; }\n  public unlock(a: bigint) { assert(this.h(a) == this.x); }'),
  },
  {
    // Zig used to consume `readonly` as a modifier, find `)` instead of a name
    // and break out of the loop: the parameter vanished from the ABI.
    name: 'TrailingBareModifierParam',
    source: contract('TrailingBareModifierParam', PLAIN_CTOR, 'public unlock(a: bigint, readonly) { assert(a == this.x); }'),
  },
  {
    name: 'OnlyBareModifierParam',
    source: contract('OnlyBareModifierParam', PLAIN_CTOR, 'public unlock(readonly) { assert(this.x == this.x); }'),
  },
  {
    // A TS `this` parameter is not `Identifier ':' Type`; six tiers used to
    // accept it as an ABI argument named `this`.
    name: 'ThisParam',
    source: contract('ThisParam', PLAIN_CTOR, 'public unlock(this: bigint, a: bigint) { assert(a == this.x); }'),
  },
  {
    name: 'DecoratedParam',
    source: contract('DecoratedParam', PLAIN_CTOR, 'public unlock(@d a: bigint) { assert(a == this.x); }'),
  },
  {
    // Rust used to read asm()'s argument without looking at `.spread`.
    name: 'AsmArgSpread',
    source: unsafeContract('AsmArgSpread', "asm(...{ body: '51', in_arity: 0, out_arity: 1 });"),
  },
  {
    name: 'AsmPushArgSpread',
    source: unsafeContract('AsmPushArgSpread', 'asm({ body: [push(...5n)], in_arity: 0, out_arity: 1 });'),
  },
];

/** Valid sources that sit next to the refused edges and must keep parsing. */
const ACCEPT_CONTROLS: RefusalCase[] = [
  {
    name: 'OverrideNamedParam',
    source: contract('OverrideNamedParam', PLAIN_CTOR, 'public unlock(override: bigint) { assert(override == this.x); }'),
  },
  {
    name: 'PrivateMethodPlainParam',
    source: contract('PrivateMethodPlainParam', PLAIN_CTOR,
      'private h(a: bigint): bigint { return a; }\n  public unlock(a: bigint) { assert(this.h(a) == this.x); }'),
  },
  {
    name: 'AsmPlain',
    source: unsafeContract('AsmPlain', "asm({ body: '51', in_arity: 0, out_arity: 1 });"),
  },
  {
    name: 'AsmPushPlain',
    source: unsafeContract('AsmPushPlain', 'asm({ body: [push(5n)], in_arity: 0, out_arity: 1 });'),
  },
];

function unsafeContract(name: string, stmt: string): string {
  return `import { UnsafeSmartContract, asm, push } from 'runar-lang';

export class ${name} extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public unlock() {
    ${stmt}
  }
}
`;
}

async function parseAcrossTiers(source: string, sourceFile: string): Promise<ParseOnlyResult[]> {
  const results = await Promise.all(ALL_TIERS.map((c) => runParseOnly(c, { source, sourceFile })));
  return results.filter((r): r is ParseOnlyResult => r !== undefined);
}

/** `tier: ok | refused | <unexpected error text>` — names the tier on failure. */
function refusalTable(results: ParseOnlyResult[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const r of results) {
    const err = r.error ?? '';
    if (r.success) out[r.compiler] = 'ACCEPTED';
    else if (PARSE_REFUSAL.test(err) && !NOT_A_PARSE_ERROR.test(err)) out[r.compiler] = 'refused';
    else out[r.compiler] = `failed for an unexpected reason: ${err.split('\n').filter(Boolean).slice(0, 2).join(' | ').slice(0, 300)}`;
  }
  return out;
}

function allRefused(): Record<string, string> {
  return Object.fromEntries(ALL_TIERS.map((c) => [c, 'refused']));
}

describe('F-0108: .runar.ts parameter forms outside the subset — seven-tier refusal', () => {
  it('CONTROL: the plain contract every case is derived from parses in every tier', async () => {
    const results = await parseAcrossTiers(
      contract('PlainControl', PLAIN_CTOR, PLAIN_METHOD),
      resolve(REPO_ROOT, 'PlainControl.runar.ts'),
    );
    expect(results.map((r) => r.compiler).sort()).toEqual([...ALL_TIERS].sort());
    const table = Object.fromEntries(
      results.map((r) => [r.compiler, r.success ? 'ok' : (r.error ?? '').slice(0, 300)]),
    );
    expect(table).toEqual(Object.fromEntries(ALL_TIERS.map((c) => [c, 'ok'])));
  }, TIER_TIMEOUT_MS);

  for (const c of ACCEPT_CONTROLS) {
    it(`CONTROL: ${c.name} parses in every tier`, async () => {
      const results = await parseAcrossTiers(c.source, resolve(REPO_ROOT, `${c.name}.runar.ts`));
      expect(results.map((r) => r.compiler).sort()).toEqual([...ALL_TIERS].sort());
      const table = Object.fromEntries(
        results.map((r) => [r.compiler, r.success ? 'ok' : (r.error ?? '').slice(0, 300)]),
      );
      expect(table).toEqual(Object.fromEntries(ALL_TIERS.map((t) => [t, 'ok'])));
    }, TIER_TIMEOUT_MS);
  }

  for (const c of CASES) {
    it(`${c.name} is refused by every tier`, async () => {
      const results = await parseAcrossTiers(c.source, resolve(REPO_ROOT, `${c.name}.runar.ts`));
      expect(results.map((r) => r.compiler).sort()).toEqual([...ALL_TIERS].sort());
      expect(refusalTable(results)).toEqual(allRefused());
    }, TIER_TIMEOUT_MS);
  }
});
