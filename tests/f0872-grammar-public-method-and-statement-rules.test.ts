/**
 * F-0872: spec/grammar.md, spec/semantics.md and docs/formats/typescript.md
 * stated rules the compiler does not implement, or omitted ones it does.
 *
 * What the code does (packages/runar-compiler/src/passes/02-validate.ts
 * ~845-870, 01-parse.ts parseForUpdate, 03-typecheck.ts KNOWN_GLOBALS):
 *  - a public method of a `SmartContract` must end with assert() (or an
 *    if/else whose branches both do); `UnsafeSmartContract` also accepts a
 *    terminal asm({... out_arity 1}); `StatefulSmartContract` has no such
 *    requirement (the compiler injects the checkPreimage entry assertion and
 *    the continuation check), so a method may end in `this.count++`.
 *  - `x++;` / `x--;` are statements the parser builds (increment_expr /
 *    decrement_expr); the for-loop iterator annotation `: bigint` is optional.
 *  - properties with a declaration initializer are not passed to super(...)
 *    and not assigned in the constructor.
 *  - EC_P, EC_N, EC_G and SigHash are known globals.
 *  - BuiltinFunction_Intent has four members.
 *  - the compiler emits no script-size diagnostic at any size (semantics.md).
 *
 * Proves: the spec text states each of the above, the real examples the
 * reviewer cited (unannotated for-loop; defaulted Counter ending in a state
 * mutation) compile with the TypeScript compiler, and the spec's builtin
 * constants are exactly the type checker's KNOWN_GLOBALS.
 * Does not prove: the other six tiers accept the same spellings (the
 * conformance suite does), or that the grammar is otherwise complete.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');
const grammar = read('spec/grammar.md');
const semantics = read('spec/semantics.md');
const tsFormat = read('docs/formats/typescript.md');

/** Text of the fenced EBNF production that starts with `name`. */
function production(name: string): string {
  const i = grammar.search(new RegExp(`^${name}\\s*$`, 'm'));
  expect(i, `production ${name} not found`).toBeGreaterThanOrEqual(0);
  return grammar.slice(i, grammar.indexOf('\n    ;', i) + 6);
}

/** The one line of `src` that matches `re`. */
const bullet = (src: string, re: RegExp): string => {
  const line = src.split('\n').find((l) => re.test(l));
  expect(line, `no line matches ${re}`).toBeTruthy();
  return line!;
};

describe('F-0872: grammar / semantics / format-guide rules', () => {
  it('the for-loop iterator type annotation is optional', () => {
    expect(production('ForStatement')).toMatch(/\[\s*':'\s*'bigint'\s*\]/);
  });

  it('the unannotated for-loop the examples use compiles', () => {
    const src = read('examples/ts/countdown-loop/CountdownLoop.runar.ts');
    expect(src).toMatch(/for \(let i = \d+n; i > 1n; i--\)/);
    const r: any = compile(src, { fileName: 'CountdownLoop.runar.ts' } as any);
    expect(r.success, JSON.stringify(r.diagnostics)).toBe(true);
  });

  it('Statement has an increment/decrement form', () => {
    const stmt = production('Statement');
    expect(stmt).toMatch(/IncrementStatement|IncDecStatement/);
    const def = grammar.match(/^(IncrementStatement|IncDecStatement)\n\s+=[\s\S]*?\n\s+;/m);
    expect(def, 'inc/dec statement production not defined').not.toBeNull();
    expect(def![0]).toContain("'++'");
    expect(def![0]).toContain("'--'");
  });

  it('public-method assert rule states the StatefulSmartContract exemption and the asm terminator', () => {
    const rule = bullet(grammar, /^- .*[Pp]ublic methods? .*MUST end with/);
    expect(rule).toContain('StatefulSmartContract');
    expect(rule).toContain('UnsafeSmartContract');
    expect(rule).toMatch(/asm/);
    const sem = bullet(semantics, /The `assert` built-in is central/);
    expect(sem).toContain('StatefulSmartContract');
  });

  it('a defaulted stateful Counter ending in a state mutation compiles with only its non-default constructor fields', () => {
    const src = `import { StatefulSmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';
class C extends StatefulSmartContract {
  count: bigint = 0n;
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public inc(sig: Sig) { assert(checkSig(sig, this.owner)); this.count++; }
}`;
    const r: any = compile(src, { fileName: 'C.runar.ts' } as any);
    expect(r.success, JSON.stringify(r.diagnostics)).toBe(true);
  });

  const statefulProbe = (body: string) => `import { StatefulSmartContract, assert } from 'runar-lang';
class T extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  ${body}
}`;

  it('a TERMINAL stateful method (no state change, no output) must still end with assert(); a mutating one need not', () => {
    // Probed in TS, Go and Rust (the other buildable tiers reject it too per the
    // seven-tier negatives): IR validation refuses a terminal method with no final assert.
    const terminal: any = compile(statefulProbe('public finish(x: bigint) { const y = x + 1n; }'), { fileName: 'T.runar.ts' } as any);
    expect(terminal.success).toBe(false);
    expect(JSON.stringify(terminal.diagnostics)).toMatch(/must end with an assert\(\)/);
    const terminalAsserted: any = compile(statefulProbe('public finish(x: bigint) { const y = x + 1n; assert(y > 0n); }'), { fileName: 'T.runar.ts' } as any);
    expect(terminalAsserted.success, JSON.stringify(terminalAsserted.diagnostics)).toBe(true);
    const mutating: any = compile(statefulProbe('public inc(x: bigint) { this.count = this.count + x; }'), { fileName: 'T.runar.ts' } as any);
    expect(mutating.success, JSON.stringify(mutating.diagnostics)).toBe(true);
  });

  it('the spec scopes the stateful exemption to methods that change state or emit outputs', () => {
    for (const rule of [bullet(grammar, /^- .*[Pp]ublic methods? .*MUST end with/), bullet(semantics, /The `assert` built-in is central/)]) {
      expect(rule).toMatch(/terminal/i);
      expect(rule).toMatch(/addOutput|state output|mutat|assign/i);
    }
  });

  it('the initializer sentence does not state an unenforced rule as fact', () => {
    // super(owner, 0n) with a defaulted `count` and `this.count = 5n` in the
    // constructor are both accepted by the compilers (the assignment is dropped),
    // so the spec may say they need not be passed/assigned, not that they are not.
    expect(grammar).not.toMatch(/is neither passed to `super\(\.\.\.\)` nor assigned/);
    expect(bullet(grammar, /^- Every property .*MUST be assigned exactly once/)).toMatch(/need not|not required|compilers? (do|does) not (yet )?(reject|enforce)/i);
  });

  it('constructor rules are stated for properties WITHOUT a declaration initializer', () => {
    expect(bullet(grammar, /^- The `super\(\.\.\.\)` call MUST pass/)).toMatch(/initializer/);
    expect(bullet(grammar, /^- Every property .*MUST be assigned exactly once/)).toMatch(/initializer/);
    expect(bullet(tsFormat, /^- Constructors must call `super\(\.\.\.\)`/)).toMatch(/initializer/);
    expect(bullet(tsFormat, /^- Constructor must call `super\(\.\.\.\)`/)).toMatch(/initializer/);
  });

  it('the intent-intrinsic count in the prose equals the production', () => {
    const members = [...production('BuiltinFunction_Intent').matchAll(/^\s*[=|]\s*'(\w+)'/gm)].length;
    const m = grammar.match(/\*\*Intent intrinsics\.\*\* The (\w+) in `BuiltinFunction_Intent`/);
    expect(m, 'intent paragraph not found').not.toBeNull();
    const words: Record<string, number> = { two: 2, three: 3, four: 4, five: 5, six: 6 };
    expect(words[m![1]!]).toBe(members);
  });

  it("the grammar defines every constant in the type checker's KNOWN_GLOBALS", () => {
    const tc = read('packages/runar-compiler/src/passes/03-typecheck.ts');
    const block = tc.slice(tc.indexOf('const KNOWN_GLOBALS'), tc.indexOf(']);', tc.indexOf('const KNOWN_GLOBALS')));
    const names = [...block.matchAll(/\[\s*'(\w+)'\s*,/g)].map((m) => m[1]!);
    expect(names.sort()).toEqual(['EC_G', 'EC_N', 'EC_P', 'SigHash']);
    const defined = new Set([...grammar.matchAll(/^\s*[=|]\s*'(\w+)'/gm)].map((m) => m[1]!));
    for (const n of names) expect(defined.has(n), `${n} is not defined by a grammar production`).toBe(true);
  });

  it('the NIST-curve note does not promise a compiler size warning', () => {
    expect(grammar).not.toMatch(/script\s*-?\s*size warning/);
    expect(semantics).toMatch(/no warning at any size/);
  });
});
