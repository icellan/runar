import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildSourceTiers, judge, compileHex, REPO, type Tier } from './tier-harness.js';

/**
 * F-0029 — on `.runar.ts`, a private method cannot replace a built-in call.
 *
 *   private checkSig(sig: Sig, pk: PubKey): boolean { return true; }
 *   public unlock(sig: Sig) { assert(checkSig(sig, this.owner)); }
 *
 * The type checker resolves the bare call to the built-in; ANF lowering
 * resolved it to the private method. The contract compiled in all seven tiers
 * to `OP_0 OP_1 OP_NIP OP_NIP` (hex 00517777): no OP_CHECKSIG, anyone can
 * spend. `private sha256(x) { return x; }` turned a hash lock into
 * `preimage == h` (hex 0087) the same way. F-0033 refused the shape on the
 * other eight surfaces.
 *
 * The rule, in every tier's type checker. A BARE call `f(...)` is refused when all
 * of these hold, which is exactly when lowering would emit the helper:
 *   - `f` is exactly the name of a built-in and of a private method;
 *   - the call passes as many arguments as the method has parameters;
 *   - lowering does not take `f` as an intrinsic before it looks at private
 *     methods (`assert`, `checkPreimage`, `currentBlockHeight`, ...: there the
 *     real built-in is emitted, see F-0175).
 * `this.f(...)` names the contract's own method in the source, in the type
 * checker and in lowering, so it stays legal.
 *
 * What this proves, per tier: the two audit probes and the captures in a
 * helper, an `if` condition and an `else` arm are refused with the shared
 * sentence; the rule holds for every name in the shared arity table that takes
 * a fixed argument count, while a private method named like a compiler
 * intrinsic is compiled like one with any other name; a count mismatch is refused too (by the type checker
 * or by R-189 in lowering, so only the verdict is pinned); so is the capture
 * with the name spelled in unicode escapes (verdict only); the KEEP rows
 * compile to the hex they had before the rule.
 * What it does NOT prove: anything about execution; `--ir` inputs; a PUBLIC
 * method named like a built-in; an import alias.
 *
 * The Zig rows fail locally until runar-zig is rebuilt with Zig 0.16.0.
 */

const SENTENCE = /Private method '(\w+)' is named like a built-in function, so the call to '\1' is ambiguous; rename the method\./;
const TIERS = buildSourceTiers();
const foldOff = (t: Tier): Tier => ({ ...t, argsFor: (s) => [...t.argsFor(s), '--disable-constant-folding'] });

const shadow = (helpers: string, body: string) => `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class Shadow extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
${helpers}
  public unlock(sig: Sig) { ${body} }
}
`;
const hashLock = (helpers: string, params: string, body: string) => `import { SmartContract, assert, sha256, toByteString } from 'runar-lang';
import type { ByteString, Sha256 } from 'runar-lang';

class HL extends SmartContract {
  readonly h: Sha256;
  constructor(h: Sha256) { super(h); this.h = h; }
${helpers}
  public unlock(${params}) { ${body} }
}
`;

const ALWAYS_TRUE = '  private checkSig(sig: Sig, pk: PubKey): boolean { return true; }\n';

const REFUSE: Array<{ name: string; text: string; file?: string }> = [
  { name: 'Shadow: private checkSig returning true', text: shadow(ALWAYS_TRUE, 'assert(checkSig(sig, this.owner));') },
  { name: 'HL: private sha256 returning its argument', text: hashLock('  private sha256(x: ByteString): Sha256 { return x as Sha256; }\n', 'preimage: ByteString', 'assert(sha256(preimage) === this.h);') },
  { name: 'suffix in upper case (.runar.TS)', text: shadow(ALWAYS_TRUE, 'assert(checkSig(sig, this.owner));'), file: 'Shadow.runar.TS' },
  { name: 'the bare call sits in another private helper', text: shadow(`${ALWAYS_TRUE}  private ok(s: Sig): boolean { return checkSig(s, this.owner); }\n`, 'assert(this.ok(sig));') },
  { name: 'the bare call is an if condition', text: shadow(ALWAYS_TRUE, 'if (checkSig(sig, this.owner)) { assert(true); } else { assert(false); }') },
  { name: 'the bare call sits in an else arm', text: shadow(ALWAYS_TRUE, 'if (len(sig) === 0n) { assert(false); } else { assert(checkSig(sig, this.owner)); }') },
  { name: 'private toByteString, called with a non-literal (lowered as the helper)', text: hashLock("  private toByteString(b: ByteString): ByteString { return b; }\n", 'preimage: ByteString', 'assert(sha256(toByteString(preimage)) === this.h);') },
];

/** Refused before and after the rule; the reason differs by tier and shape. */
const REFUSED_ANYWAY: Array<{ name: string; text: string }> = [
  { name: 'helper with fewer parameters than the call has arguments (R-189)', text: shadow('  private checkSig(sig: Sig): boolean { return true; }\n', 'assert(checkSig(sig, this.owner));') },
  { name: 'helper with an extra, unread parameter (R-189)', text: shadow('  private checkSig(sig: Sig, pk: PubKey, x: bigint): boolean { return true; }\n', 'assert(checkSig(sig, this.owner));') },
  // `sha\u0032\u0035\u0036` is the identifier `sha256`. ts and rust decode it; the others refuse the backslash.
  { name: 'sha256 spelled with \\uXXXX escapes in the method and the call', text: hashLock('  private sha\\u0032\\u0035\\u0036(x: ByteString): Sha256 { return x as Sha256; }\n', 'preimage: ByteString', 'assert(sha\\u0032\\u0035\\u0036(preimage) === this.h);') },
  { name: 'sha256 spelled with a \\u{X} escape in the method and the call', text: hashLock('  private sha\\u{32}56(x: ByteString): Sha256 { return x as Sha256; }\n', 'preimage: ByteString', 'assert(sha\\u{32}56(preimage) === this.h);') },
  { name: 'checkSig spelled with a \\uXXXX escape in the method and the call', text: shadow('  private check\\u0053ig(sig: Sig, pk: PubKey): boolean { return true; }\n', 'assert(check\\u0053ig(sig, this.owner));') },
  { name: 'checkSig spelled with a \\uXXXX escape in the call only', text: shadow(ALWAYS_TRUE, 'assert(check\\u0053ig(sig, this.owner));') },
  { name: 'checkSig spelled with a \\uXXXX escape in the method only', text: shadow('  private check\\u0053ig(sig: Sig, pk: PubKey): boolean { return true; }\n', 'assert(checkSig(sig, this.owner));') },
];

/** Hex measured before the rule. */
const KEEP: Array<{ name: string; text: string; hex: string }> = [
  { name: 'no helper: the real OP_CHECKSIG', text: shadow('', 'assert(checkSig(sig, this.owner));'), hex: '00ac' },
  { name: 'this.checkSig(...) names the own method', text: shadow(ALWAYS_TRUE, 'assert(this.checkSig(sig, this.owner));'), hex: '00517777' },
  { name: 'private checkSig that is never called bare next to the real sha256', text: hashLock('  private checkSig(a: bigint): bigint { return a; }\n', 'preimage: ByteString', 'assert(sha256(preimage) === this.h);'), hex: 'a80087' },
  { name: 'private _checkSig wrapping the real checkSig', text: shadow('  private _checkSig(sig: Sig, pk: PubKey): boolean { return checkSig(sig, pk); }\n', 'assert(this._checkSig(sig, this.owner));'), hex: '00ac' },
  { name: 'private _checkSig wrapper called bare: not the name of a built-in', text: shadow('  private _checkSig(sig: Sig, pk: PubKey): boolean { return checkSig(sig, pk); }\n', 'assert(_checkSig(sig, this.owner));'), hex: '00ac' },
  { name: 'private check_sig wrapper called bare: not the name of a built-in', text: shadow('  private check_sig(sig: Sig, pk: PubKey): boolean { return checkSig(sig, pk); }\n', 'assert(check_sig(sig, this.owner));'), hex: '00ac' },
  { name: 'private toByteString, called with a literal (lowered as the built-in)', text: hashLock("  private toByteString(b: ByteString): ByteString { return b; }\n", 'preimage: ByteString', "assert(sha256(cat(preimage, toByteString('00'))) === this.h);"), hex: '01007ea80087' },
];

const counter = (helpers: string, body: string) => `import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
${helpers}
  public inc(x: bigint) { ${body} }
}
`;
const helper = (name: string, count: number) =>
  `  private ${name}(${Array.from({ length: count }, (_, k) => `a${k}: bigint`).join(', ')}): bigint { return 1n; }\n`;
const indexing = (helpers: string) => hashLock(helpers, 'preimage: ByteString, i: bigint', 'const b: ByteString = preimage[i]; assert(sha256(b) === this.h);');

/**
 * name -> argument counts of one table in the TS tier's copy of the shared
 * arity file. One table at a time: `BUILTIN_ARITY` holds the built-ins,
 * `INTRINSIC_ARITY` the calls only the compiler emits (F-0410).
 */
function arityTable(tableName: 'BUILTIN_ARITY' | 'INTRINSIC_ARITY'): Array<[string, number]> {
  const src = readFileSync(join(REPO, 'packages/runar-compiler/src/ir/builtin-arity.ts'), 'utf8');
  const block = new RegExp(`^const ${tableName}\\b[^\n]*\\{\n([\\s\\S]*?)^\\};`, 'm').exec(src)?.[1];
  if (block === undefined) throw new Error(`${tableName} not found in builtin-arity.ts`);
  return [...block.matchAll(/^ {2}(\w+): \[(\d+)/gm)].map((m) => [m[1]!, Number(m[2])]);
}
/** Lowered as the built-in even when a private method has the name. */
const INTRINSIC_FIRST = ['assert', 'checkPreimage', 'extractPrevOutputScript', 'requireOutputP2PKH', 'continuationAmount', 'currentBlockHeight'];
/** The validator refuses any call of this name outright, before the type checker runs. */
const REFUSED_EARLIER = ['verifySP1FRI'];

/** One private method per built-in, each called bare with its own parameters. */
function sweep(table: Array<[string, number]>): string {
  const body = table.map(([name, count], i) => {
    const ps = Array.from({ length: count }, (_, k) => `a${k}`);
    // The validator wants a contract property as the Rabin key.
    const args = name === 'verifyRabinSig' ? [...ps.slice(0, 3), 'this.k'] : ps;
    return `  private ${name}(${ps.map((p) => `${p}: bigint`).join(', ')}): bigint { return 1n; }
  private c${i}(${ps.map((p) => `${p}: bigint`).join(', ')}): void { const r = ${name}(${args.join(', ')}); }\n`;
  }).join('');
  return `import { SmartContract, assert } from 'runar-lang';\n\nclass Sweep extends SmartContract {\n  readonly k: bigint;\n  constructor(k: bigint) { super(k); this.k = k; }\n${body}  public unlock(x: bigint) { assert(x === this.k); }\n}\n`;
}

let dir = '';
let n = 0;
beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'f0029-')); });
afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });
function write(text: string, file = 'Shadow.runar.ts'): string {
  const path = join(mkdtempSync(join(dir, `c${n++}-`)), file);
  writeFileSync(path, text);
  return path;
}
const each = (f: (t: Tier) => string): Record<string, string> => Object.fromEntries(TIERS.map((t) => [t.id, f(t)]));

describe('F-0029: a private method cannot replace a built-in call on .runar.ts', () => {
  it('has all seven tiers', () => {
    expect(TIERS.filter((t) => t.cmd === null).map((t) => t.id)).toEqual([]);
  });

  for (const row of REFUSE) {
    it(`refused: ${row.name}`, () => {
      const path = write(row.text, row.file);
      const got = each((t) => {
        const j = judge(t, path);
        if (j.verdict !== 'rejected') return `ACCEPTED: ${compileHex(t, path)}`;
        return SENTENCE.test(j.diag) ? 'refused' : `wrong diagnostic: ${j.diag.slice(0, 300)}`;
      });
      expect(got).toEqual(each(() => 'refused'));
    }, 900_000);
  }

  for (const row of REFUSED_ANYWAY) {
    it(`refused (verdict only): ${row.name}`, () => {
      const path = write(row.text);
      expect(each((t) => judge(t, path).verdict)).toEqual(each(() => 'rejected'));
    }, 900_000);
  }

  it('the rule names every built-in of the shared arity table', () => {
    const table = arityTable('BUILTIN_ARITY').filter(([name]) => !INTRINSIC_FIRST.includes(name) && !REFUSED_EARLIER.includes(name));
    expect(table.length).toBeGreaterThan(100);
    const path = write(sweep(table), 'Sweep.runar.ts');
    const got = each((t) => {
      const j = judge(t, path);
      return `${j.verdict}; missing: ${table.filter(([name]) => !j.diag.includes(`so the call to '${name}' is ambiguous`)).map(([name]) => name).join(', ')}`;
    });
    expect(got).toEqual(each(() => 'rejected; missing: '));
  }, 900_000);

  // F-0410's intrinsic names are not built-ins: no source call spells one, and
  // the calls the compiler emits are never handed to a method of the same name.
  it('a private method named like a compiler intrinsic does not replace the emitted call', () => {
    const intrinsics = arityTable('INTRINSIC_ARITY');
    expect(intrinsics.map(([name]) => name).sort()).toEqual(['__array_access', 'computeStateOutput', 'computeStateOutputHash']);
    const helpers = intrinsics.map(([name, count]) => helper(name, count)).join('');
    // A stateful method (computeStateOutput*) and a byte index (__array_access).
    // Each tier must answer the same with and without the methods. Ruby, Java
    // and Zig do not lower a byte index (F-0166 ported it to four tiers), so
    // there a refusal both ways is allowed; wherever it compiles, one script.
    const cases = [
      { plain: counter('', 'this.count++; assert(x > 0n);'), helped: counter(helpers, 'this.count++; assert(x > 0n);'), mustCompile: TIERS.map((t) => t.id) },
      { plain: indexing(''), helped: indexing(helpers), mustCompile: ['ts', 'go', 'rust', 'python'] },
    ];
    for (const row of cases) {
      const a = write(row.plain);
      const b = write(row.helped);
      for (const mode of [(t: Tier) => t, foldOff]) {
        const outcome = (path: string) => each((t) => (judge(mode(t), path).verdict === 'rejected' ? 'rejected' : compileHex(mode(t), path)));
        const plain = outcome(a);
        const want = compileHex(mode(TIERS.find((t) => t.id === 'ts')!), a);
        expect(plain).toEqual(each((t) => (!row.mustCompile.includes(t.id) && plain[t.id] === 'rejected' ? 'rejected' : want)));
        expect(outcome(b)).toEqual(plain);
      }
    }
    // With the method, a bare call is that method: the same script as under any
    // other name, not the intrinsic.
    for (const [name, count] of intrinsics) {
      const args = Array(count).fill('x').join(', ');
      const calling = (callee: string) => write(counter(helper(callee, count), `const r = ${callee}(${args}); this.count++; assert(r === x);`));
      const renamed = calling('own');
      const named = calling(name);
      for (const mode of [(t: Tier) => t, foldOff]) {
        const want = compileHex(mode(TIERS.find((t) => t.id === 'ts')!), renamed);
        expect(each((t) => compileHex(mode(t), renamed)), name).toEqual(each(() => want));
        expect(each((t) => compileHex(mode(t), named)), name).toEqual(each(() => want));
      }
    }
    // Without a method of that name, a source program cannot call one at all.
    for (const [name, count] of intrinsics) {
      const path = write(counter('', `const r = ${name}(${Array(count).fill('x').join(', ')}); assert(x > 0n);`));
      expect(each((t) => judge(t, path).verdict), name).toEqual(each(() => 'rejected'));
    }
  }, 900_000);

  for (const row of KEEP) {
    it(`kept: ${row.name}`, () => {
      const path = write(row.text);
      expect(each((t) => compileHex(t, path))).toEqual(each(() => row.hex));
      expect(each((t) => compileHex(foldOff(t), path))).toEqual(each(() => row.hex));
    }, 900_000);
  }
});
