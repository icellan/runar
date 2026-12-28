import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, compileHex, judge } from './tier-harness.js';

/**
 * A `.runar.ts` class member that a tier's parser does not convert is refused if
 * it could hold a check or state. Each kind below was dropped without a message
 * by at least one tier:
 *
 *     #super(n: bigint) { assert(n > 5n); }
 *     public go(x: bigint) { super(x); assert(x === this.h); }
 *
 * compiled in the Rust tier to the script without the `n > 5n` check, and the
 * same contract with `private set super(n: bigint) { ... }` in all seven.
 *
 * What this proves: all seven tiers refuse every source in REFUSED, and give the
 * sentence a row names; and the sources in ACCEPTED compile to one script, the
 * same in every tier and the same as without the member.
 *
 * The four hand-written parsers (Python, Zig, Ruby, Java) keep no tree of an
 * ignored member, and Rust reads its tree against a list of call-free nodes. They
 * refuse what they cannot prove free of a check, so they also refuse some call-free
 * code that TS and Go ignore: UNPROVEN. Go refuses a template and `await n` too. No tier may compile it to another script.
 *
 * What it does NOT prove: anything about the eight other surfaces. A get/set
 * accessor and a static property without a call are still ignored
 * (f0193-ts-class-member-skip-parity.test.ts, f0176-duplicate-declaration-parity
 * .test.ts): they hold no check, and a contract that reads one is refused.
 *
 * The Zig rows need compilers/zig/zig-out/bin/runar-zig built from this source
 * (CI pins Zig 0.16.0).
 */

const TIERS = buildSourceTiers();
const all = <T>(v: T) => Object.fromEntries(TIERS.map((t) => [t.id, v]));
const flat = (s: string) => s.replace(/\s+/g, ' ');

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'ts-member-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

const src = (member: string, call = '', head = 'class P extends SmartContract') => {
  const file = join(mkdtempSync(join(dir, `c${n++}-`)), 'P.runar.ts');
  writeFileSync(file, `import { SmartContract, assert } from 'runar-lang';
${head} {
  readonly h: bigint;
  constructor(h: bigint) { super(h); this.h = h; }
  ${member}
  public go(x: bigint) { ${call} assert(x === this.h); }
}
`);
  return file;
};

const NAME = 'a class member name must be an identifier: quoted, numeric and computed member names are not supported';
const never = (what: string) =>
  `${what} may hold a check (a call, throw or new), but it is not part of the contract and never runs: ` +
  'the check would be dropped. ' +
  'Declare a method instead';

const DECORATOR = 'decorators are not supported in a contract: a check in one would be dropped';

/** `want`: the sentence, and the tiers that give it. The others refuse the source in their own words. */
const REFUSED: { name: string; member: string; call?: string; head?: string; file?: string; want?: [string, string[]] }[] = [
  { name: '#super, called as super(x)', member: '#super(n: bigint) { assert(n > 5n); }', call: 'super(x);', want: [NAME, ['go', 'rust']] },
  { name: '#name method', member: '#chk(n: bigint) { assert(n > 5n); }', want: [NAME, ['go', 'rust']] },
  { name: 'static #name method', member: 'static #chk(n: bigint) { assert(n > 5n); }', want: [NAME, ['go', 'rust']] },
  { name: '#name property', member: 'readonly #n: bigint = 5n;', want: [NAME, ['go', 'rust']] },
  { name: 'static #name property', member: 'static readonly #n: bigint = 5n;', want: [NAME, ['ts', 'go', 'rust']] },
  { name: '#name getter', member: 'get #n(): bigint { return 1n; }', want: [NAME, ['ts', 'go', 'rust']] },
  { name: 'quoted getter', member: "get 'n'(): bigint { return 1n; }", want: [NAME, ['ts', 'go', 'rust']] },
  { name: 'computed getter', member: "get ['n'](): bigint { return 1n; }", want: [NAME, ['ts', 'go', 'rust']] },
  {
    name: 'static block',
    member: 'static { assert(false); }',
    want: ['unsupported class member: static initializer block. A contract class holds only properties, a constructor and methods', ['ts', 'go', 'rust']],
  },
  {
    name: 'index signature',
    member: '[k: string]: any;',
    want: ['unsupported class member: index signature. A contract class holds only properties, a constructor and methods', ['ts', 'go', 'rust']],
  },
  { name: 'accessor field', member: 'accessor n: bigint = 5n;' },
  { name: 'accessor #name field', member: 'accessor #n: bigint = 5n;' },
  { name: 'public method without a body', member: 'public chk(n: bigint): void;', want: ["method 'chk' has no body", ['ts', 'go', 'rust']] },
  { name: 'private method without a body', member: 'private chk(n: bigint): void;', call: 'this.chk(x);', want: ["method 'chk' has no body", ['ts', 'go', 'rust']] },
  { name: 'abstract method', member: 'abstract chk(n: bigint): void;', head: 'abstract class P extends SmartContract', want: ["method 'chk' has no body", ['ts', 'rust']] },
  { name: 'decorator on a method', member: '@guard(assert(false)) private chk(n: bigint) { assert(n > 5n); }', call: 'this.chk(x);' },
  { name: 'decorator on its own line', member: '@guard\n  private chk(n: bigint) { assert(n > 5n); }', call: 'this.chk(x);' },
  { name: 'decorator on a property', member: '@guard() readonly n: bigint = 5n;' },
  { name: 'decorator on a getter', member: '@guard() get n(): bigint { return 1n; }' },
  { name: 'decorator on the class', member: '', head: '@guard(5n) class P extends SmartContract' },
  { name: 'decorator on an exported class', member: '', head: '@guard(5n)\nexport class P extends SmartContract' },
  { name: 'setter super, called as super(x)', member: 'private set super(n: bigint) { assert(n > 5n); }', call: 'super(x);', want: [never("accessor 'super'"), Object.keys(all(0))] },
  { name: 'getter with an assert', member: 'get n(): bigint { assert(this.h > 5n); return 1n; }', want: [never("accessor 'n'"), Object.keys(all(0))] },
  { name: 'static getter with an assert', member: 'static get n(): bigint { assert(false); return 1n; }', want: [never("accessor 'n'"), Object.keys(all(0))] },
  {
    name: 'setter that calls a helper',
    member: 'private chk(n: bigint) { assert(n > 5n); } set k(n: bigint) { if (n > 1n) { this.chk(n); } }',
    want: [never("accessor 'k'"), Object.keys(all(0))],
  },
  ...['(this.chk)(n)', "this['chk'](n)"].map((call) => ({
    name: `setter with ${call}`,
    member: `private chk(n: bigint) { assert(n > 5n); } set k(n: bigint) { ${call}; }`,
    want: [never("accessor 'k'"), Object.keys(all(0))] as [string, string[]],
  })),
  // Calls and checks that are not `name(`, `)(` or `](`.
  ...[
    'assert!(n > 5n);', 'assert<boolean>(n > 5n);', 'assert<Array<Array<boolean>>>(n > 5n);',
    'this.catch(n);', 'this.if(n);', 'this.return(n);', 'const s = `${assert(n > 5n)}`;', 'assert`${n > 5n}`;',
    'const r = /"/; this.chk(n); const s = /"/;', 'const r = /[/*]/;\n this.chk(n);\n const s = /[*/]/;',
    // TypeScript reads a call in each; the Go tier's grammar does not.
    'assert\n`${n > 5n}`;', 'this.chk\n`${n}`;', '(assert)\n`${n > 5n}`;', 'assert\n`x`;', 'await (n);',
    'if (n <= 5n) { throw n; }', 'const q = new this.chk(n);', 'const q = new this.chk;',
  ].map((body) => ({
    name: `setter with ${body.replace(/\n/g, '')}`,
    member: `private chk(n: bigint) { assert(n > 5n); } private set k(n: bigint) { ${body} }`,
    want: [never("accessor 'k'"), Object.keys(all(0))] as [string, string[]],
  })),
  ...['assert!(false)', 'assert<boolean>(false)', '`${assert(false)}`', 'this.catch(false)', 'new assert(false)'].map((value) => ({
    name: `static property = ${value}`, member: `static readonly n: boolean = ${value};`,
  })),
  ...['@guard(assert(false)) ', '@guard\n  ', '@guard public '].map((d) => ({
    name: `decorator on the constructor: ${d.trim()}`,
    file: `import { SmartContract, assert } from 'runar-lang';
class P extends SmartContract {
  readonly h: bigint;
  ${d}constructor(h: bigint) { super(h); this.h = h; }
  public go(x: bigint) { assert(x === this.h); }
}
`,
    member: '',
    want: [DECORATOR, ['ts', 'go']] as [string, string[]],
  })),
  { name: 'decorator on a method parameter', member: 'private chk(@guard(assert(false)) n: bigint) { assert(n > 5n); }', call: 'this.chk(x);' },
  { name: 'decorator on a setter parameter', member: 'set k(@guard n: bigint) { }' },
  { name: 'decorator on a static block', member: '@guard static { }' },
  { name: 'decorator on an index signature', member: '@guard [k: string]: any;' },
  { name: 'decorator after a modifier', member: 'public @guard chk(n: bigint) { assert(n > 5n); }' },
  // `yield` is a reserved word in a class, which Rust says; the others read a call.
  { name: 'setter with yield (n);', member: 'private set k(n: bigint) { yield (n); }', want: [never("accessor 'k'"), ['ts', 'go', 'python', 'zig', 'ruby', 'java']] },
  // A comment in a script, not in a module. The Go tier's grammar reads one.
  { name: 'setter with a call after -->', member: 'private chk(n: bigint) { assert(n > 5n); } set k(n: bigint) { let y = n;\n--> this.chk(n);\n }' },
  { name: 'static property with a call', member: 'static readonly n: boolean = assert(false);', want: [never("static property 'n'"), Object.keys(all(0))] },
];

const ACCEPTED: Record<string, string> = {
  'getter without a call': 'get n(): bigint { if (this.h > (5n)) { return (1n); } return 2n; }',
  'setter without a call': 'private set n(v: bigint) { }',
  'getter without a body': 'get n(): bigint;',
  'static property without a call': 'static readonly n: bigint = (5n + 1n) * 2n;',
  'a lone semicolon': ';',
  'setter with grouping parentheses only':
    'set k(v: bigint) { const a = !(v > (5n)); for (let i = (0n); i < 2n; i++) { } if (!(a) && (v !== 1n)) { return; } }',
};

/** Free of a check. A tier ignores the member or refuses it. */
const UNPROVEN: Record<string, string> = {
  'template without a call': 'get s(): bigint { const s = `a${this.h}`; return 1n; }',
  'division': 'get s(): bigint { return (this.h + 1n) / 2n; }',
  'regular expression': 'get s(): bigint { const r = /a/; return 1n; }',
  '`<` before `> (`': 'get s(): boolean { return this.h < 9n && this.h > (5n); }',
  'function that is not called': 'get s(): bigint { const f = (a: bigint) => a; return 1n; }',
  'static value with a division': 'static readonly n: bigint = (5n + 1n) / 2n;',
};

describe('.runar.ts class members that a parser does not convert (seven tiers)', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const c of REFUSED) {
    it(`refused: ${c.name}`, () => {
      const file = src(c.member, c.call, c.head);
      if (c.file !== undefined) writeFileSync(file, c.file);
      const verdicts = Object.fromEntries(TIERS.map((t) => {
        const r = judge(t, file);
        if (r.verdict !== 'rejected') return [t.id, 'ACCEPTED'];
        const named = !c.want?.[1].includes(t.id) || flat(r.diag).includes(c.want[0]);
        return [t.id, named ? 'refused' : `other diagnostic: ${r.diag.slice(-300)}`];
      }));
      expect(verdicts).toEqual(all('refused'));
    }, 900_000);
  }

  for (const [name, member] of Object.entries(ACCEPTED)) {
    it(`ignored: ${name}`, () => {
      const file = src(member);
      const without = compileHex(TIERS.find((t) => t.id === 'ts')!, src(''));
      expect(Object.fromEntries(TIERS.map((t) => [t.id, compileHex(t, file)]))).toEqual(all(without));
    }, 900_000);
  }

  for (const [name, member] of Object.entries(UNPROVEN)) {
    it(`ignored or refused: ${name}`, () => {
      const file = src(member);
      const without = compileHex(TIERS.find((t) => t.id === 'ts')!, src(''));
      expect(Object.fromEntries(TIERS.map((t) =>
        [t.id, judge(t, file).verdict === 'rejected' ? without : compileHex(t, file)]))).toEqual(all(without));
    }, 900_000);
  }
});
