/**
 * F-0090 (AG-BUG-018 / CL-GAP-409, TypeScript tier): `compileFromANF` takes an
 * `ANFProgram` object and ran only part of the rules `loadANFFromJSON` applies
 * to an IR file, so it gave a locking script for programs the loader refuses.
 *
 * Each probe starts from a checked-in conformance IR and applies one edit to
 * the JSON (fed to the loader) and to the loaded object (fed to
 * `compileFromANF`).
 *
 * Proves: the object path refuses each edit with the loader's exact
 * diagnostic, refuses a constant left in its JSON form (`7`, `"100n"`), and
 * every checked-in golden IR still compiles to the same bytes with the
 * program untouched.
 * Does NOT prove: anything about the exported single passes (`lowerToStack`
 * checks none of this), or the loader's rules on the JSON text (size, float
 * syntax such as `1.0`), which an object cannot break.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileFromANF, loadANFFromJSON } from '../index.js';
import type { ANFProgram } from '../ir/index.js';

const TESTS = resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/tests');
const read = (fixture: string): string => readFileSync(join(TESTS, fixture, 'expected-ir.json'), 'utf8');

// The same edit runs on the parsed JSON and on the loaded program.
/* eslint-disable @typescript-eslint/no-explicit-any */
type Edit = (program: any) => void;
const method = (p: any, name: string): any => p.methods.find((m: any) => m.name === name);
const value = (p: any, m: string, binding: string): any =>
  method(p, m).body.find((b: any) => b.name === binding).value;

function messageOf(run: () => unknown): string | null {
  try {
    run();
  } catch (e) {
    return (e as Error).message;
  }
  return null;
}

const PROBES: Array<{ name: string; fixture: string; edit: Edit; want: string }> = [
  {
    name: 'R-126 add_output with one state value for two mutable fields',
    fixture: 'cond-write-multi-field',
    edit: (p) => { value(p, 'bump', 't25').stateValues.length = 1; },
    want: 'state value',
  },
  {
    name: 'N-205 verifyRabinSig key from a spending parameter',
    fixture: 'oracle-price',
    edit: (p) => { value(p, 'settle', 't6').args[3] = 't4'; },
    want: 'verifyRabinSig',
  },
  {
    name: 'R-163 verifyRabinSig with five arguments',
    fixture: 'oracle-price',
    edit: (p) => { value(p, 'settle', 't6').args.push('t5'); },
    want: 'argument(s)',
  },
  {
    name: 'N-060 reserved parameter name',
    fixture: 'covenant-vault',
    edit: (p) => { method(p, 'spend').params[0].name = '_codePart'; },
    want: '_codePart',
  },
  {
    name: 'sighashFlag 999999',
    fixture: 'covenant-vault',
    edit: (p) => { value(p, 'spend', 't5').sighashFlag = 999999; },
    want: 'no BSV spend can satisfy',
  },
  {
    name: 'sighashFlag 0x42 with sigHashType 65 declared',
    fixture: 'covenant-vault',
    edit: (p) => { method(p, 'spend').sigHashType = 65; value(p, 'spend', 't5').sighashFlag = 0x42; },
    want: 'the SDK signs a preimage the script rejects',
  },
  {
    name: 'unknown bindingVariant',
    fixture: 'covenant-vault',
    edit: (p) => { value(p, 'spend', 't5').bindingVariant = 'bogus'; },
    want: 'invalid bindingVariant',
  },
  {
    name: 'unknown parentClass',
    fixture: 'covenant-vault',
    edit: (p) => { p.parentClass = 'Bogus'; },
    want: 'parentClass must be one of',
  },
  {
    name: 'empty contractName',
    fixture: 'covenant-vault',
    edit: (p) => { p.contractName = ''; },
    want: 'contractName',
  },
  {
    name: 'super() outside a constructor',
    fixture: 'covenant-vault',
    edit: (p) => { method(p, 'spend').body.unshift({ name: 't900', value: { kind: 'call', func: 'super', args: [] } }); },
    want: 'super() is only valid in a constructor',
  },
  {
    name: 'nesting past MAX_NESTING',
    fixture: 'covenant-vault',
    edit: (p) => {
      let body: any[] = [];
      for (let i = 0; i < 400; i++) {
        body = [{ name: `t${900 + i}`, value: { kind: 'if', cond: 't0', then: body, else: [] } }];
      }
      method(p, 'spend').body.unshift(...body);
    },
    want: 'nesting',
  },
];

const asm = (a: unknown): any => ({
  contractName: 'Anyone',
  parentClass: 'UnsafeSmartContract',
  properties: [],
  methods: [{
    name: 'unlock',
    isPublic: true,
    params: [],
    body: [
      { name: 't0', value: { kind: 'load_const', value: a } },
      { name: 't1', value: { kind: 'load_const', value: 7n } },
      { name: 't2', value: { kind: 'raw_script', bytes: '9c', in_arity: 2, out_arity: 1 } },
    ],
  }],
});

describe('F-0090: compileFromANF runs the IR loader rules', () => {
  it.each(PROBES)('$name', ({ fixture, edit, want }) => {
    const doc = JSON.parse(read(fixture));
    edit(doc);
    const loader = messageOf(() => loadANFFromJSON(JSON.stringify(doc)));
    expect(loader).toContain(want);

    const program = loadANFFromJSON(read(fixture));
    edit(program);
    expect(messageOf(() => compileFromANF(program))).toBe(loader);
  });

  it.each([[7], [1e30], ['100n'], ['-7n']])('refuses a load_const left in its JSON form: %s', (constant) => {
    expect(messageOf(() => compileFromANF(asm(constant)))).toMatch(
      /^IR validation: method unlock binding t0: load_const value .* must be a bigint/,
    );
  });

  it('refuses a fractional count and an unknown kind in their own words', () => {
    const fraction = asm(7n);
    fraction.methods[0].body.unshift({
      name: 't900', value: { kind: 'loop', count: 1.5, start: 0n, step: 1, iterVar: 'i', body: [] },
    });
    expect(messageOf(() => compileFromANF(fraction))).toBe(
      'IR validation: the program contains the number 1.5; every IR number is an integer',
    );
    const kind = asm(7n);
    kind.methods[0].body[1].value.kind = 'bogus';
    expect(messageOf(() => compileFromANF(kind))).toContain('bogus');
  });

  it('refuses a property initialValue and a loop start left in their JSON form', () => {
    const withProp = asm(7n);
    withProp.properties = [{ name: 'k', type: 'bigint', readonly: true, initialValue: '100n' }];
    expect(messageOf(() => compileFromANF(withProp))).toMatch(
      /^IR validation: property k: initialValue "100n" must be a bigint/,
    );
    const withLoop = asm(7n);
    withLoop.methods[0].body.unshift({
      name: 't900', value: { kind: 'loop', count: 1, start: 5, step: 1, iterVar: 'i', body: [] },
    });
    expect(messageOf(() => compileFromANF(withLoop))).toMatch(
      /^IR validation: method unlock binding t900: loop start 5 must be a bigint/,
    );
  });

  it('compiles every golden IR to its golden script and leaves the program alone', () => {
    let compiled = 0;
    for (const fixture of readdirSync(TESTS)) {
      if (!existsSync(join(TESTS, fixture, 'expected-ir.json')) || !existsSync(join(TESTS, fixture, 'expected-script.hex'))) continue;
      const { compilers } = JSON.parse(readFileSync(join(TESTS, fixture, 'source.json'), 'utf8'));
      if (compilers && !compilers.includes('ts')) continue;
      const program: ANFProgram = loadANFFromJSON(read(fixture));
      const before = structuredClone(program);
      const refusal = messageOf(() => {
        const golden = readFileSync(join(TESTS, fixture, 'expected-script.hex'), 'utf8').trim();
        if (compileFromANF(program).scriptHex !== golden) throw new Error('bytes differ from the golden');
      });
      expect([fixture, refusal]).toEqual([fixture, null]);
      expect(program).toEqual(before);
      compiled++;
    }
    expect(compiled).toBeGreaterThan(90);
  });
});
