/**
 * The stateful recovery renders the ANF of an artifact as TypeScript. The
 * artifact is untrusted input, and its names, types, operators, constants and
 * operand references went into the source as they were. The re-compile check
 * did not stop this: the Rúnar parser skips comments and top-level statements
 * outside the contract class, so `ok: true` came with executable code around
 * an honest contract.
 *
 * Proves: a string from the ANF that is not a plain name, known type, known
 * operator, hex constant or resolvable reference sends the script to the
 * byte-only path; and verification refuses source that would run code when
 * loaded, whichever layer produced it.
 * Does not prove: that the recovered contract is safe to use, only that
 * loading its source runs nothing but the runar-lang import.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { compile } from 'runar-compiler';
import { hexToBytes } from 'runar-testing';
import {
  decompile, disassemble, liftMultiMethod, liftStraightLine, splitMethods, verifyDecompilation,
} from '../src/index.js';
import { loadTimeCodeError } from '../src/verify.js';

const SRC = `
import { StatefulSmartContract, assert, abs, ByteString } from 'runar-lang';
class Tally extends StatefulSmartContract {
  total: bigint;
  tag: ByteString;
  constructor(total: bigint, tag: ByteString) { super(total, tag); this.total = total; this.tag = tag; }
  public bump(by: bigint) {
    assert(by > 7n);
    assert(-by < 0n);
    assert(abs(by) > 1n);
    assert(this.tag !== 'aabb');
    this.total = this.total + by;
  }
}
`;
const built = compile(SRC, { fileName: 'Tally.runar.ts' }).artifact!;

/* eslint-disable @typescript-eslint/no-explicit-any */
type Anf = any;
function recover(tamper: (anf: Anf) => void) {
  const anf = structuredClone(built.anf) as Anf;
  tamper(anf);
  return decompile(built.script, {
    constructorSlots: built.constructorSlots,
    stateFields: built.stateFields,
    anf,
  });
}
const bump = (anf: Anf) => anf.methods.find((m: any) => m.name === 'bump');
const values = (anf: Anf, kind: string): any[] =>
  bump(anf).body.map((b: any) => b.value).filter((v: any) => v.kind === kind);
const gt = (anf: Anf) => values(anf, 'bin_op').find((v) => v.op === '>');
const tag = (anf: Anf) => values(anf, 'load_const').find((v) => v.value === 'aabb');

const PAYLOADS: Array<[string, (anf: Anf) => void]> = [
  ['contract name, statement', (a) => {
    a.contractName = 'Tally extends Object {}; console.log("PWNED"); export class Tally';
  }],
  ['contract name, second class with a static block', (a) => {
    a.contractName = 'X { static { console.log("PWNED"); } }\nexport class Tally';
  }],
  ['contract name with a trailing newline', (a) => { a.contractName = 'Tally\n/* PWNED */'; }],
  ['property name', (a) => { a.properties[1].name = 'tag /* PWNED */'; }],
  ['property type', (a) => { a.properties[1].type = 'ByteString /* PWNED */'; }],
  ['parameter name', (a) => { bump(a).params[0].name = 'by /* PWNED */'; }],
  ['parameter type', (a) => { bump(a).params[0].type = 'bigint /* PWNED */'; }],
  ['method name', (a) => { bump(a).name = 'bump /* PWNED */'; }],
  ['loaded parameter', (a) => {
    values(a, 'load_param').find((v) => v.name === 'by').name = 'by /* PWNED */';
  }],
  ['loaded property', (a) => {
    values(a, 'load_prop').find((v) => v.name === 'tag').name = 'tag /* PWNED */';
  }],
  ['updated property', (a) => { values(a, 'update_prop')[0].name = 'total /* PWNED */'; }],
  ['binary operator', (a) => { gt(a).op = '/* PWNED */ >'; }],
  ['unary operator', (a) => { values(a, 'unary_op')[0].op = '/* PWNED */ -'; }],
  ['called function name', (a) => {
    values(a, 'call').find((v) => v.func === 'abs').func = 'abs /* PWNED */';
  }],
  ['string constant', (a) => { tag(a).value = "aabb' /* PWNED */ + '"; }],
  ['object constant', (a) => { tag(a).value = ["'aabb' /* PWNED */"]; }],
  ['operand reference', (a) => { gt(a).right = '7n /* PWNED */'; }],
];

describe('decompile() does not render code carried by artifact ANF', () => {
  it('control: the untouched ANF is recovered as a stateful contract', () => {
    const res = recover(() => {});
    expect(res.ok).toBe(true);
    expect(res.source).toContain('export class Tally extends StatefulSmartContract');
  });

  for (const [name, tamper] of PAYLOADS) {
    it(`refuses a payload in the ${name}`, () => {
      const res = recover(tamper);
      expect(res.source).not.toContain('PWNED');
      expect(res.recoveryPath).toBe('raw_script');
      expect(res.ok).toBe(true);
    });
  }
});

// A slot's paramIndex names the recovered property (`prop0`), without any ANF.
describe('decompile() does not render code carried by a constructor slot', () => {
  // A ByteString slot: with another type a payload fails to re-compile anyway.
  const lock = compile(`
import { SmartContract, assert, ByteString, sha256 } from 'runar-lang';
class Lock extends SmartContract {
  readonly digest: ByteString;
  constructor(digest: ByteString) { super(digest); this.digest = digest; }
  public open(x: ByteString) { assert(sha256(x) === this.digest); }
}
`, { fileName: 'Lock.runar.ts' }).artifact!;
  const recoverSlot = (paramIndex: any) =>
    decompile(lock.script, {
      constructorSlots: lock.constructorSlots!.map((slot) => ({ ...slot, paramIndex })),
    });

  it('control: a numeric index names the property', () => {
    const res = recoverSlot(0);
    expect(res.ok).toBe(true);
    expect(res.source).toContain('readonly prop0');
  });

  for (const index of ['0 /* PWNED */', '0/*\nPWNED */', 'PWNED']) {
    it(`refuses the index ${JSON.stringify(index)}`, () => {
      const res = recoverSlot(index);
      expect(res.source).not.toContain('PWNED');
      expect(res.recoveryPath).toBe('raw_script');
      expect(res.ok).toBe(true);

      // Both lifters are exported and take slots without decompile() around them.
      const constructorSlots = lock.constructorSlots!.map((slot) => ({ ...slot, paramIndex: index as any }));
      const { methods } = splitMethods(disassemble(hexToBytes(lock.script)));
      expect(liftStraightLine(methods[0]!.ops, { constructorSlots }).ok).toBe(false);
      expect(liftMultiMethod(methods, { constructorSlots }).ok).toBe(false);
    });
  }
});

describe('verifyDecompilation refuses source that runs code when loaded', () => {
  const good = `import { SmartContract, assert } from 'runar-lang';
export class C extends SmartContract {
  constructor() { super(); }
  public m(x: bigint): void { assert(x > 1n); }
}
`;
  const target = hexToBytes(compile(good, { fileName: 'C.runar.ts' }).scriptHex!);

  it('control: the plain contract verifies', () => {
    expect(verifyDecompilation(target, good)).toEqual({ ok: true });
  });

  const bad: Array<[string, string]> = [
    ['a statement', `${good}console.log(1);\n`],
    ['a default-exported expression', `${good}export default console.log(1);\n`],
    ['a declaration', `const x = console.log(1);\n${good}`],
    ['a second class', `${good}class D {}\n`],
    ['another import', `import 'node:fs';\n${good}`],
    ['a side-effect form of the runar-lang import', `import 'runar-lang';\n${good}`],
    ['a static block', good.replace('  constructor', '  static { console.log(1); }\n  constructor')],
    ['a static initializer', good.replace('  constructor', '  static y = console.log(1);\n  constructor')],
    ['a computed member name', good.replace('  constructor', '  [console.log(1)]() {}\n  constructor')],
    ['a base class expression', good.replace('extends SmartContract', 'extends (console.log(1), SmartContract)')],
    ['a decorator', good.replace('  public m', '  @(console.log(1)) public m')],
  ];
  for (const [name, source] of bad) {
    it(`refuses ${name}`, () => {
      const v = verifyDecompilation(target, source);
      expect(v.ok).toBe(false);
      if (v.ok) return;
      expect(v.kind).toBe('compile-error');
      if (v.kind !== 'compile-error') return;
      expect(v.message).toContain('recovered source');
    });
  }

  it('accepts the shape of every shipped template', () => {
    const { entries } = JSON.parse(
      readFileSync(new URL('../templates-data.json', import.meta.url), 'utf8'),
    ) as { entries: Array<{ source: string }> };
    expect(entries.length).toBeGreaterThan(0);
    for (const { source } of entries) expect(loadTimeCodeError(source)).toBeNull();
  });
});
