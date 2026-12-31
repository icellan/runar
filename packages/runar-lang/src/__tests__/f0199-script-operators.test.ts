import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { SmartContract, StatefulSmartContract, abs, bool, divmod, num2bin, pack, safediv, safemod } from '../runtime/index.js';
import { StatefulSmartContract as PlainBase } from '../index.js';
import { RawNumber, encodeScriptNumber } from '../script-operators.js';
import { rewriteContracts, scriptOperators } from '../vitest.js';
import { parseAst } from 'vitest/node';

// F-0199: contract classes run as plain TypeScript, with their operators
// rewritten by the plugin in ../vitest.ts (installed by the root
// vitest.config.ts), against the shared table
// packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json (derived
// on @bsv/sdk Spend).
//
// Proves: every row, chained ones included, gives the script's bytes and its
// numeric reading, or throws where the script fails; state is a plain number in
// the next call; a contract class that was not rewritten is refused.
// Does not prove: anything about code outside a contract class, which keeps
// JavaScript's operators.

interface Row { rpn: string[]; bytes: string; num?: string }
const { rows } = JSON.parse(
  readFileSync(resolve(__dirname, '../../../runar-zig/src/fixtures/f0199-native-operators-onchain.json'), 'utf8'),
) as { rows: Row[] };

class Ops extends StatefulSmartContract {
  count: bigint;
  cells: bigint[];

  constructor(count: bigint = 0n, cells: bigint[] = []) {
    super(count, cells);
    this.count = count;
    this.cells = cells;
  }

  public evaluate(rpn: string[]): any {
    let s: any[] = [];
    for (const t of rpn) {
      if (/^-?[0-9]+$/.test(t)) {
        s = [...s, BigInt(t)];
        continue;
      }
      const b = s.pop();
      if (t === 'neg') { s = [...s, -b]; continue; }
      if (t === 'not') { s = [...s, ~b]; continue; }
      if (t === 'abs') { s = [...s, abs(b)]; continue; }
      if (t === 'pack') { s = [...s, pack(b)]; continue; }
      const a = s.pop();
      if (t === 'add') s = [...s, a + b];
      else if (t === 'sub') s = [...s, a - b];
      else if (t === 'mul') s = [...s, a * b];
      else if (t === 'div') s = [...s, a / b];
      else if (t === 'mod') s = [...s, a % b];
      else if (t === 'shl') s = [...s, a << b];
      else if (t === 'shr') s = [...s, a >> b];
      else if (t === 'and') s = [...s, a & b];
      else if (t === 'or') s = [...s, a | b];
      else if (t === 'xor') s = [...s, a ^ b];
      else if (t === 'eq') s = [...s, a === b ? 1n : 0n];
      else if (t === 'ne') s = [...s, a !== b ? 1n : 0n];
      else if (t === 'lt') s = [...s, a < b ? 1n : 0n];
      else if (t === 'le') s = [...s, a <= b ? 1n : 0n];
      else if (t === 'gt') s = [...s, a > b ? 1n : 0n];
      else if (t === 'ge') s = [...s, a >= b ? 1n : 0n];
      else if (t === 'safediv') s = [...s, safediv(a, b)];
      else if (t === 'safemod') s = [...s, safemod(a, b)];
      else if (t === 'divmod') s = [...s, divmod(a, b)];
      else if (t === 'num2bin') s = [...s, num2bin(a, b)];
      else throw new Error(`unmapped operator ${t}`);
    }
    return s[0];
  }

  public plusZero(v: any): any { return v + 0n; }

  // Every assignment form; 'é' keeps offsets honest in a non-ASCII source.
  public assigned(a: any, n: bigint): any {
    a <<= n;
    a >>= n;
    a >>= n;
    a |= 256n;
    for (let i = 0n; i < 2n; i++) a += 1n;
    const old = a--;
    if ('é' === 'e' + '') return 0n;
    return [old, a, --a];
  }

  public halve(): void { this.count >>= 1n; }
  public restore(): void { this.count = this.count | 5n; }
  public orZero(): void { this.count = this.count | 0n; }
  public both(): void { this.count = (this.count >> 1n) | 5n; }
  public outer(): void { this.halve(); this.count = this.count | 5n; }
  public halveCell(i: bigint): void { this.cells[Number(i)]! >>= 1n; }
  public boolOfRaw(): boolean { return bool(this.count >> 1n); }
  public bytes(a: any, b: any): any { return [a & b, a | b, a ^ b, ~a, a + b, a === b]; }
}

const attempt = (f: () => unknown): string => {
  try {
    return String(f());
  } catch (e) {
    expect(String(e)).not.toMatch(/unmapped|not a function|undefined/);
    return 'abort';
  }
};
const hex = (v: unknown) =>
  typeof v === 'string' ? v : Buffer.from(v instanceof RawNumber ? v.bytes : encodeScriptNumber(v as bigint)).toString('hex');

describe('F-0199: a contract class run as plain TypeScript follows the script', () => {
  const value = (r: Row): unknown => new Ops().evaluate(r.rpn);

  it('has the whole table', () => expect(rows.length).toBe(255));

  for (const r of rows) {
    it(r.rpn.join(' '), () => {
      expect(attempt(() => hex(value(r)))).toBe(r.bytes);
      if (!['num2bin', 'pack'].includes(r.rpn[r.rpn.length - 1]!)) {
        expect(attempt(() => new Ops().plusZero(value(r)))).toBe(r.num ?? 'abort');
      }
    });
  }

  it('assignments, ++ and --', () => {
    // ff00 -> fe00 -> 7f00 -> 3f80; 3f80 | 0001 = 3f81 = -0x13f; + 2.
    expect(new Ops().assigned(255n, 1n)).toEqual([-0x13dn, -0x13en, -0x13fn]);
  });

  it('byte strings', () => {
    expect(new Ops().bytes('0ff0', '00ff')).toEqual(['00f0', '0fff', '0f0f', 'f00f', '0ff000ff', false]);
    expect(() => new Ops().bytes('0ff0', 'ff')).toThrow(/equal lengths/);
  });

  // packages/runar-sdk/src/__tests__/f0199-state-boundary-two-spends.test.ts
  // proves these verdicts with two chained transactions.
  it('state is a minimal number in the next spend', () => {
    const c = new Ops(1n, [1n, 1n]);
    c.halve();
    expect(c.count).toBe(0n);
    expect(() => c.restore()).toThrow(/equal lengths/);
    c.orZero();
    expect(c.count).toBe(0n);
    for (const run of [(o: Ops) => o.both(), (o: Ops) => o.outer()]) {
      const o = new Ops(1n);
      run(o);
      expect(o.count).toBe(5n);
    }
    c.halveCell(0n);
    expect(c.cells).toEqual([0n, 1n]);
  });

  it('a builtin reads its argument as a number', () => {
    expect(() => new Ops(1n).boolOfRaw()).toThrow(/non-minimally encoded/);
  });
});

describe('F-0199: a contract that was not rewritten is refused', () => {
  // The plugin finds a base class by its name; these hide it.
  const Runtime = SmartContract;
  const Plain = PlainBase;
  class OnRuntime extends Runtime {}
  class OnPlain extends Plain {}

  it('on construction, from both entry points', () => {
    expect(() => new OnRuntime()).toThrow(/OnRuntime runs with JavaScript's operators/);
    expect(() => new OnPlain()).toThrow(/runar-lang\/vitest/);
  });

  const transform = (body: string) => {
    const code = `class A extends SmartContract { m(x) { ${body} } }`;
    const stmt = body.startsWith('switch')
      ? { type: 'SwitchStatement', start: 38, end: 38 + body.length }
      : { type: 'UpdateExpression', operator: '++', start: 38, end: 38 + body.length,
          argument: { type: 'CallExpression', start: 38, end: 38 + body.length - 2,
            callee: { type: 'Identifier', name: 'x', start: 38, end: 39 } } };
    const program = { type: 'Program', start: 0, end: code.length, body: [{
      type: 'ClassDeclaration', start: 0, end: code.length,
      superClass: { type: 'Identifier', name: 'SmartContract', start: 16, end: 29 },
      body: { type: 'ClassBody', start: 30, end: code.length, body: [stmt] },
    }] };
    return scriptOperators().transform.call({ parse: () => program }, code);
  };

  it('and forms the rewrite cannot express fail the transform', () => {
    expect(() => transform('switch (x) {}')).toThrow(/if statements/);
    expect(() => transform('x()++')).toThrow(/side effect/);
  });

  it('a rewritten expression keeps its lines, and a rewritten file is left alone', () => {
    const code = `class A extends SmartContract {
  m(x) {
    const y = (
      x
      + 1n
    ) * -(
      x
    );
    this.z
      += y
        << 2n;
    return y;
  }
}`;
    const out = rewriteContracts(code, parseAst(code) as never);
    expect(out).not.toMatch(/ \+=? |<< 2n/);
    expect(out.split('\n')).toHaveLength(code.split('\n').length);
    expect(out.split('\n').indexOf('    return y;')).toBe(code.split('\n').indexOf('    return y;'));
    expect(rewriteContracts(out, parseAst(out) as never)).toBe(out);
  });
});
