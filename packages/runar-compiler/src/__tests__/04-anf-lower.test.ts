import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { lowerToANF } from '../passes/04-anf-lower.js';
import { compile } from '../index.js';
// @ts-expect-error vitest resolves this via alias (runar-testing is not a tsc dep of runar-compiler)
import { ScriptVM } from 'runar-testing';
import type { ContractNode } from '../ir/index.js';
import type {
  ANFProgram,
  ANFMethod,
  ANFBinding,
} from '../ir/index.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function parseContract(source: string): ContractNode {
  const result = parse(source);
  if (!result.contract) {
    throw new Error(`Parse failed: ${result.errors.map(e => e.message).join(', ')}`);
  }
  return result.contract;
}

function lowerSource(source: string): ANFProgram {
  return lowerToANF(parseContract(source));
}

function findMethod(program: ANFProgram, name: string): ANFMethod {
  const method = program.methods.find(m => m.name === name);
  if (!method) {
    throw new Error(`Method '${name}' not found. Available: ${program.methods.map(m => m.name).join(', ')}`);
  }
  return method;
}

function bindingNames(bindings: ANFBinding[]): string[] {
  return bindings.map(b => b.name);
}

function bindingsOfKind(bindings: ANFBinding[], kind: string): ANFBinding[] {
  return bindings.filter(b => b.value.kind === kind);
}

/** Recursive variant: also descends into `if` branches and `loop` bodies. */
function bindingsOfKindDeep(bindings: ANFBinding[], kind: string): ANFBinding[] {
  const out: ANFBinding[] = [];
  for (const b of bindings) {
    if (b.value.kind === kind) out.push(b);
    if (b.value.kind === 'if') {
      out.push(...bindingsOfKindDeep(b.value.then, kind));
      out.push(...bindingsOfKindDeep(b.value.else, kind));
    } else if (b.value.kind === 'loop') {
      out.push(...bindingsOfKindDeep(b.value.body, kind));
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Pass 4: ANF Lower', () => {
  // ---------------------------------------------------------------------------
  // Basic structure
  // ---------------------------------------------------------------------------

  describe('basic structure', () => {
    it('produces an ANFProgram with contract name', () => {
      const source = `
        class P2PKH extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) {
            super(pk);
            this.pk = pk;
          }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      expect(program.contractName).toBe('P2PKH');
    });

    it('lowers properties', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          count: bigint;
          constructor(pk: PubKey, count: bigint) {
            super(pk, count);
            this.pk = pk;
            this.count = count;
          }
          public m() { assert(true); }
        }
      `;
      const program = lowerSource(source);
      expect(program.properties).toHaveLength(2);
      expect(program.properties[0]).toEqual({ name: 'pk', type: 'PubKey', readonly: true });
      expect(program.properties[1]).toEqual({ name: 'count', type: 'bigint', readonly: false });
    });

    it('lowers constructor as a method named "constructor"', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) {
            super(x);
            this.x = x;
          }
          public m() { assert(true); }
        }
      `;
      const program = lowerSource(source);
      const ctor = findMethod(program, 'constructor');
      expect(ctor.isPublic).toBe(false);
      expect(ctor.params).toEqual([{ name: 'x', type: 'bigint' }]);
    });

    it('produces method params correctly', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      expect(unlock.isPublic).toBe(true);
      expect(unlock.params).toEqual([{ name: 'sig', type: 'Sig' }]);
    });
  });

  // ---------------------------------------------------------------------------
  // Sequential temp naming
  // ---------------------------------------------------------------------------

  describe('sequential temporary naming', () => {
    it('generates sequential temp names (t0, t1, t2...)', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      const names = bindingNames(unlock.body);
      // All temp names should follow t<N> pattern or be named variables
      const tempNames = names.filter(n => /^t\d+$/.test(n));
      expect(tempNames.length).toBeGreaterThan(0);

      // Check that temp indices are sequential (no gaps or reuse)
      const indices = tempNames.map(n => parseInt(n.slice(1)));
      for (let i = 1; i < indices.length; i++) {
        expect(indices[i]).toBeGreaterThan(indices[i - 1]!);
      }
    });
  });

  // ---------------------------------------------------------------------------
  // Nested expression flattening
  // ---------------------------------------------------------------------------

  describe('nested expression flattening', () => {
    it('flattens assert(checkSig(sig, this.pk)) into sequential bindings', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      const kinds = unlock.body.map(b => b.value.kind);

      // Should see: load_param for sig, load_prop for pk, call for checkSig, assert
      expect(kinds).toContain('load_param');
      expect(kinds).toContain('load_prop');
      expect(kinds).toContain('call');
      expect(kinds).toContain('assert');
    });

    it('load_param is produced for method parameters', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      const loadParams = bindingsOfKind(unlock.body, 'load_param');
      expect(loadParams.length).toBeGreaterThanOrEqual(1);
      const paramNames = loadParams.map(b => (b.value as { kind: 'load_param'; name: string }).name);
      expect(paramNames).toContain('sig');
    });

    it('load_prop is produced for this.pk access', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      const loadProps = bindingsOfKind(unlock.body, 'load_prop');
      expect(loadProps.length).toBeGreaterThanOrEqual(1);
      const propNames = loadProps.map(b => (b.value as { kind: 'load_prop'; name: string }).name);
      expect(propNames).toContain('pk');
    });

    it('call binding references temp names for args', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      const calls = bindingsOfKind(unlock.body, 'call');
      const checkSigCall = calls.find(b => (b.value as { func: string }).func === 'checkSig');
      expect(checkSigCall).toBeDefined();

      const callValue = checkSigCall!.value as { kind: 'call'; func: string; args: string[] };
      expect(callValue.args).toHaveLength(2);
      // Each arg should be a reference to a binding name (e.g. t0, t1)
      for (const arg of callValue.args) {
        expect(typeof arg).toBe('string');
      }
      // F-0377: ... and it must be the RIGHT binding: checkSig(sig, this.pk)
      // takes the load_param of `sig` and then the load_prop of `pk`, each bound
      // earlier in the method body.
      const byName = new Map(unlock.body.map(b => [b.name, b] as const));
      const [sigRef, pkRef] = callValue.args;
      expect(byName.get(sigRef!)?.value).toMatchObject({ kind: 'load_param', name: 'sig' });
      expect(byName.get(pkRef!)?.value).toMatchObject({ kind: 'load_prop', name: 'pk' });
      const idx = (n: string) => unlock.body.findIndex(b => b.name === n);
      expect(idx(sigRef!)).toBeLessThan(idx(checkSigCall!.name));
      expect(idx(pkRef!)).toBeLessThan(idx(checkSigCall!.name));
    });

    it('assert binding references the checkSig result temp', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          constructor(pk: PubKey) { super(pk); this.pk = pk; }
          public unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const program = lowerSource(source);
      const unlock = findMethod(program, 'unlock');
      const asserts = bindingsOfKind(unlock.body, 'assert');
      expect(asserts.length).toBeGreaterThanOrEqual(1);

      const assertVal = asserts[0]!.value as { kind: 'assert'; value: string };
      // The assert value should reference the call result
      expect(typeof assertVal.value).toBe('string');
      // F-0377: ... namely the checkSig call binding itself.
      const refd = unlock.body.find(b => b.name === assertVal.value);
      expect(refd?.value).toMatchObject({ kind: 'call', func: 'checkSig' });
    });
  });

  // ---------------------------------------------------------------------------
  // Binary expression lowering
  // ---------------------------------------------------------------------------

  describe('binary expression lowering', () => {
    it('lowers a + b into bin_op with references', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m(a: bigint) {
            const b: bigint = a + this.x;
            assert(b > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const binOps = bindingsOfKind(method.body, 'bin_op');
      expect(binOps.length).toBeGreaterThanOrEqual(1);

      const addOp = binOps.find(b => (b.value as { op: string }).op === '+');
      expect(addOp).toBeDefined();
      const addVal = addOp!.value as { kind: 'bin_op'; op: string; left: string; right: string };
      expect(addVal.left).toBeTruthy();
      expect(addVal.right).toBeTruthy();
    });
  });

  // ---------------------------------------------------------------------------
  // If/else lowering
  // ---------------------------------------------------------------------------

  describe('if/else lowering', () => {
    it('creates nested ANF blocks for if/else', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m(a: bigint) {
            if (a > 0n) {
              assert(true);
            } else {
              assert(false);
            }
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const ifs = bindingsOfKind(method.body, 'if');
      expect(ifs.length).toBeGreaterThanOrEqual(1);

      const ifVal = ifs[0]!.value as {
        kind: 'if';
        cond: string;
        then: ANFBinding[];
        else: ANFBinding[];
      };
      expect(typeof ifVal.cond).toBe('string');
      expect(ifVal.then.length).toBeGreaterThan(0);
      expect(ifVal.else.length).toBeGreaterThan(0);
      // F-0377: cond is the `a > 0n` comparison binding, and each branch asserts
      // its own literal (true in then, false in else).
      expect(method.body.find(b => b.name === ifVal.cond)?.value).toMatchObject({ kind: 'bin_op', op: '>' });
      const branchLiteral = (branch: ANFBinding[]) => {
        const a = branch.find(b => b.value.kind === 'assert')!.value as { value: string };
        return (branch.find(b => b.name === a.value)!.value as { value: unknown }).value;
      };
      expect(branchLiteral(ifVal.then)).toBe(true);
      expect(branchLiteral(ifVal.else)).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------
  // Property access lowering
  // ---------------------------------------------------------------------------

  describe('property access lowering', () => {
    it('lowers this.x to load_prop', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            const val: bigint = this.x;
            assert(val > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loadProps = bindingsOfKind(method.body, 'load_prop');
      expect(loadProps.length).toBeGreaterThanOrEqual(1);
      expect((loadProps[0]!.value as { name: string }).name).toBe('x');
    });
  });

  // ---------------------------------------------------------------------------
  // Assert lowering
  // ---------------------------------------------------------------------------

  describe('assert lowering', () => {
    it('lowers assert(expr) into assert ANF node', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            assert(true);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const asserts = bindingsOfKind(method.body, 'assert');
      expect(asserts.length).toBeGreaterThanOrEqual(1);

      const assertNode = asserts[0]!.value as { kind: 'assert'; value: string };
      expect(assertNode.kind).toBe('assert');
      expect(typeof assertNode.value).toBe('string');
      // F-0377: the operand is the binding holding the literal `true`.
      expect(method.body.find(b => b.name === assertNode.value)?.value).toMatchObject({
        kind: 'load_const',
        value: true,
      });
    });
  });

  // ---------------------------------------------------------------------------
  // Constants lowering
  // ---------------------------------------------------------------------------

  describe('constants lowering', () => {
    it('lowers bigint literals to load_const', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            const a: bigint = 42n;
            assert(a > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const consts = bindingsOfKind(method.body, 'load_const');
      const bigintConsts = consts.filter(
        b => typeof (b.value as { value: unknown }).value === 'bigint'
      );
      expect(bigintConsts.length).toBeGreaterThanOrEqual(1);
      const vals = bigintConsts.map(b => (b.value as { value: bigint }).value);
      expect(vals).toContain(42n);
    });

    it('lowers boolean literals to load_const', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            assert(true);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const consts = bindingsOfKind(method.body, 'load_const');
      const boolConsts = consts.filter(
        b => typeof (b.value as { value: unknown }).value === 'boolean'
      );
      expect(boolConsts.length).toBeGreaterThanOrEqual(1);
      // F-0377: the literal that was lowered is `true` (not just some boolean).
      expect(boolConsts.map(b => (b.value as { value: boolean }).value)).toContain(true);
    });
  });

  // ---------------------------------------------------------------------------
  // For-loop lowering
  // ---------------------------------------------------------------------------

  describe('for-loop lowering', () => {
    it('lowers a bounded for-loop into a loop ANF node', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i < 5n; i++) {
              sum = sum + 1n;
            }
            assert(sum > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loops = bindingsOfKind(method.body, 'loop');
      expect(loops.length).toBeGreaterThanOrEqual(1);

      const loopVal = loops[0]!.value as {
        kind: 'loop';
        count: number;
        body: ANFBinding[];
        iterVar: string;
      };
      expect(loopVal.count).toBe(5);
      expect(loopVal.iterVar).toBe('i');
      expect(loopVal.body.length).toBeGreaterThan(0);
    });
  });

  // ---------------------------------------------------------------------------
  // ByteString + lowering (C4)
  // ---------------------------------------------------------------------------

  describe('ByteString concatenation lowering', () => {
    it('lowers ByteString + ByteString with result_type bytes', () => {
      const source = `
        class C extends SmartContract {
          readonly x: ByteString;
          constructor(x: ByteString) { super(x); this.x = x; }
          public m(y: ByteString) {
            const z: ByteString = this.x + y;
            assert(len(z) > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const binOps = bindingsOfKind(method.body, 'bin_op');
      const addOp = binOps.find(b => (b.value as { op: string }).op === '+');
      expect(addOp).toBeDefined();
      const addVal = addOp!.value as { kind: 'bin_op'; op: string; result_type?: string };
      expect(addVal.result_type).toBe('bytes');
    });
  });

  // ---------------------------------------------------------------------------
  // RabinSig/RabinPubKey equality lowering (M3)
  // ---------------------------------------------------------------------------

  describe('RabinSig/RabinPubKey equality lowering', () => {
    it('=== on two RabinPubKey values produces numeric equality (no result_type bytes)', () => {
      const source = `
        class C extends SmartContract {
          readonly rpk: RabinPubKey;
          constructor(rpk: RabinPubKey) { super(rpk); this.rpk = rpk; }
          public m(otherPk: RabinPubKey) {
            assert(this.rpk === otherPk);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const binOps = bindingsOfKind(method.body, 'bin_op');
      const eqOp = binOps.find(b => (b.value as { op: string }).op === '===');
      expect(eqOp).toBeDefined();
      const eqVal = eqOp!.value as { kind: 'bin_op'; op: string; result_type?: string };
      expect(eqVal.result_type).toBeUndefined();
    });
  });

  // ---------------------------------------------------------------------------
  // Non-constant loop bound error (M5)
  // ---------------------------------------------------------------------------

  describe('non-constant loop bound error', () => {
    it('throws an error for non-constant loop bound', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m(n: bigint) {
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i < n; i++) {
              sum = sum + 1n;
            }
            assert(sum > 0n);
          }
        }
      `;
      expect(() => lowerSource(source)).toThrow(/loop bound|compile time/i);
    });
  });

  // ---------------------------------------------------------------------------
  // Non-zero start and countdown loop shapes (issue #121)
  // ---------------------------------------------------------------------------

  describe('non-zero-start and countdown loop shapes', () => {
    type LoopVal = { kind: 'loop'; count: number; start: bigint; step: 1 | -1 };

    it('lowers a loop with a non-zero start value (start=1, step=+1, count=3)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 1n; i <= 3n; i++) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loops = bindingsOfKind(method.body, 'loop');
      expect(loops.length).toBe(1);
      const loop = loops[0]!.value as LoopVal;
      expect(loop.start).toBe(1n);
      expect(loop.step).toBe(1);
      expect(loop.count).toBe(3);
    });

    it('lowers a countdown loop (start=3, step=-1, count=3)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 3n; i > 0n; i--) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loops = bindingsOfKind(method.body, 'loop');
      expect(loops.length).toBe(1);
      const loop = loops[0]!.value as LoopVal;
      expect(loop.start).toBe(3n);
      expect(loop.step).toBe(-1);
      expect(loop.count).toBe(3);
    });

    it('lowers an inclusive countdown loop (start=3, step=-1, count=3)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 3n; i >= 1n; i--) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loops = bindingsOfKind(method.body, 'loop');
      expect(loops.length).toBe(1);
      const loop = loops[0]!.value as LoopVal;
      expect(loop.start).toBe(3n);
      expect(loop.step).toBe(-1);
      expect(loop.count).toBe(3);
    });

    it('still lowers a zero-start counting-up loop (start=0, step=+1, count=4)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i <= 3n; i++) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loops = bindingsOfKind(method.body, 'loop');
      expect(loops.length).toBe(1);
      const loop = loops[0]!.value as LoopVal;
      expect(loop.start).toBe(0n);
      expect(loop.step).toBe(1);
      expect(loop.count).toBe(4);
    });
  });

  // ---------------------------------------------------------------------------
  // Param name shadowing a property (issue #130) — both resolution directions
  // ---------------------------------------------------------------------------

  describe('param name shadowing a property (#130)', () => {
    const source = `
      class C extends SmartContract {
        readonly x: bigint;
        constructor(x: bigint) { super(x); this.x = x; }
        public m(x: bigint) {
          assert(x === this.x);
        }
      }
    `;

    it('bare identifier `x` resolves to the param (load_param), not the property', () => {
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loadParams = bindingsOfKind(method.body, 'load_param')
        .filter(b => (b.value as { name: string }).name === 'x');
      expect(loadParams.length).toBe(1);
    });

    it('explicit `this.x` still resolves to the property (load_prop)', () => {
      const program = lowerSource(source);
      const method = findMethod(program, 'm');
      const loadProps = bindingsOfKind(method.body, 'load_prop')
        .filter(b => (b.value as { name: string }).name === 'x');
      expect(loadProps.length).toBe(1);
    });
  });

  // ---------------------------------------------------------------------------
  // Assignment lowering: update_prop
  // ---------------------------------------------------------------------------

  describe('property update lowering', () => {
    it('lowers this.x = expr to update_prop', () => {
      const source = `
        class C extends SmartContract {
          count: bigint;
          constructor(count: bigint) { super(count); this.count = count; }
          public increment() {
            this.count = this.count + 1n;
            assert(true);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'increment');
      const updateProps = bindingsOfKind(method.body, 'update_prop');
      expect(updateProps.length).toBeGreaterThanOrEqual(1);
      const upd = updateProps[0]!.value as { kind: 'update_prop'; name: string; value: string };
      expect(upd.name).toBe('count');
    });
  });

  // ---------------------------------------------------------------------------
  // super() call lowering
  // ---------------------------------------------------------------------------

  describe('super call lowering', () => {
    it('lowers super() to a call ANF node with func "super"', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() { assert(true); }
        }
      `;
      const program = lowerSource(source);
      const ctor = findMethod(program, 'constructor');
      const calls = bindingsOfKind(ctor.body, 'call');
      const superCall = calls.find(b => (b.value as { func: string }).func === 'super');
      expect(superCall).toBeDefined();
    });
  });

  // ---------------------------------------------------------------------------
  // StatefulSmartContract auto-injection
  // ---------------------------------------------------------------------------

  describe('StatefulSmartContract auto-injection', () => {
    const COUNTER_STATEFUL = `
      class Counter extends StatefulSmartContract {
        count: bigint;
        constructor(count: bigint) { super(count); this.count = count; }
        public increment() { this.count++; }
      }
    `;

    it('injects check_preimage at the start of public methods', () => {
      const program = lowerSource(COUNTER_STATEFUL);
      const method = findMethod(program, 'increment');
      const checkPreimages = bindingsOfKind(method.body, 'check_preimage');
      expect(checkPreimages.length).toBeGreaterThanOrEqual(1);
    });

    it('injects state continuation (get_state_script + computeStateOutput + change output + assert) for state-mutating methods', () => {
      const program = lowerSource(COUNTER_STATEFUL);
      const method = findMethod(program, 'increment');

      const getStateScripts = bindingsOfKind(method.body, 'get_state_script');
      expect(getStateScripts.length).toBeGreaterThanOrEqual(1);

      // Check that computeStateOutput is called (builds raw output bytes, no hash)
      const calls = bindingsOfKind(method.body, 'call');
      const computeOutputCall = calls.find(b => (b.value as { func: string }).func === 'computeStateOutput');
      expect(computeOutputCall).toBeDefined();

      // Check that buildChangeOutput is called (builds P2PKH change output).
      // Issue #116: the change segment is now gated on `_changeAmount != 0`, so
      // buildChangeOutput lives inside the then-branch of an `if` node.
      const buildChangeCall = bindingsOfKindDeep(method.body, 'call')
        .find(b => (b.value as { func: string }).func === 'buildChangeOutput');
      expect(buildChangeCall).toBeDefined();
      // The change segment is a runtime conditional, not an unconditional cat.
      const changeIf = bindingsOfKind(method.body, 'if').find(
        b => bindingsOfKindDeep([b], 'call')
          .some(c => (c.value as { func: string }).func === 'buildChangeOutput'),
      );
      expect(changeIf).toBeDefined();

      // Check that hash256 is called (hashes concatenated outputs)
      const hash256Call = calls.find(b => (b.value as { func: string }).func === 'hash256');
      expect(hash256Call).toBeDefined();

      const extractOutputHashCall = calls.find(b => (b.value as { func: string }).func === 'extractOutputHash');
      expect(extractOutputHashCall).toBeDefined();

      // Final assert for state continuation
      const asserts = bindingsOfKind(method.body, 'assert');
      expect(asserts.length).toBeGreaterThanOrEqual(2); // checkPreimage assert + state continuation assert
    });

    it('appends txPreimage as an implicit parameter', () => {
      const program = lowerSource(COUNTER_STATEFUL);
      const method = findMethod(program, 'increment');
      const preimageParam = method.params.find(p => p.name === 'txPreimage');
      expect(preimageParam).toBeDefined();
      expect(preimageParam!.type).toBe('SigHashPreimage');
    });

    it('does not inject state continuation for non-mutating methods', () => {
      const source = `
        class Auction extends StatefulSmartContract {
          readonly auctioneer: PubKey;
          highestBid: bigint;
          constructor(auctioneer: PubKey, highestBid: bigint) {
            super(auctioneer, highestBid);
            this.auctioneer = auctioneer;
            this.highestBid = highestBid;
          }
          public close(sig: Sig) {
            assert(checkSig(sig, this.auctioneer));
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'close');

      // Should have check_preimage
      const checkPreimages = bindingsOfKind(method.body, 'check_preimage');
      expect(checkPreimages.length).toBeGreaterThanOrEqual(1);

      // Should NOT have get_state_script (close does not mutate state)
      const getStateScripts = bindingsOfKind(method.body, 'get_state_script');
      expect(getStateScripts).toHaveLength(0);
    });

    it('injects state continuation for methods that mutate state via assignment', () => {
      const source = `
        class Auction extends StatefulSmartContract {
          readonly auctioneer: PubKey;
          highestBid: bigint;
          constructor(auctioneer: PubKey, highestBid: bigint) {
            super(auctioneer, highestBid);
            this.auctioneer = auctioneer;
            this.highestBid = highestBid;
          }
          public bid(amount: bigint) {
            assert(amount > this.highestBid);
            this.highestBid = amount;
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'bid');

      // Should have get_state_script (bid mutates highestBid)
      const getStateScripts = bindingsOfKind(method.body, 'get_state_script');
      expect(getStateScripts.length).toBeGreaterThanOrEqual(1);
    });

    it('lowers this.txPreimage as load_param instead of load_prop', () => {
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          readonly deadline: bigint;
          constructor(count: bigint, deadline: bigint) {
            super(count, deadline);
            this.count = count;
            this.deadline = deadline;
          }
          public increment() {
            assert(extractLocktime(this.txPreimage) < this.deadline);
            this.count++;
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'increment');

      // this.txPreimage should be lowered as load_param, not load_prop
      const loadParams = bindingsOfKind(method.body, 'load_param');
      const txPreimageParams = loadParams.filter(
        b => (b.value as { name: string }).name === 'txPreimage'
      );
      expect(txPreimageParams.length).toBeGreaterThanOrEqual(1);

      // It should NOT appear as load_prop
      const loadProps = bindingsOfKind(method.body, 'load_prop');
      const txPreimageProps = loadProps.filter(
        b => (b.value as { name: string }).name === 'txPreimage'
      );
      expect(txPreimageProps).toHaveLength(0);
    });

    it('lowers this.addOutput() to add_output nodes', () => {
      const source = `
        class FT extends StatefulSmartContract {
          owner: PubKey;
          balance: bigint;
          constructor(owner: PubKey, balance: bigint) {
            super(owner, balance);
            this.owner = owner;
            this.balance = balance;
          }
          public transfer(to: PubKey, amount: bigint, sats: bigint) {
            assert(amount > 0n);
            this.addOutput(sats, to, amount);
            this.addOutput(sats, this.owner, this.balance - amount);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'transfer');

      const addOutputs = bindingsOfKind(method.body, 'add_output');
      expect(addOutputs).toHaveLength(2);

      // Each add_output has satoshis and stateValues
      const first = addOutputs[0]!.value as { kind: 'add_output'; satoshis: string; stateValues: string[] };
      expect(first.stateValues).toHaveLength(2);
    });

    it('injects multi-output continuation when addOutput is used', () => {
      const source = `
        class FT extends StatefulSmartContract {
          owner: PubKey;
          balance: bigint;
          constructor(owner: PubKey, balance: bigint) {
            super(owner, balance);
            this.owner = owner;
            this.balance = balance;
          }
          public transfer(to: PubKey, amount: bigint, sats: bigint) {
            this.addOutput(sats, to, amount);
            this.addOutput(sats, this.owner, this.balance - amount);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'transfer');

      // Should have cat (to concatenate outputs), hash256, extractOutputHash, and final assert
      const calls = bindingsOfKind(method.body, 'call');
      const catCall = calls.find(b => (b.value as { func: string }).func === 'cat');
      expect(catCall).toBeDefined();
      const hash256Call = calls.find(b => (b.value as { func: string }).func === 'hash256');
      expect(hash256Call).toBeDefined();
      const extractCall = calls.find(b => (b.value as { func: string }).func === 'extractOutputHash');
      expect(extractCall).toBeDefined();
    });

    it('does not inject single-output continuation when addOutput is used', () => {
      const source = `
        class FT extends StatefulSmartContract {
          owner: PubKey;
          balance: bigint;
          constructor(owner: PubKey, balance: bigint) {
            super(owner, balance);
            this.owner = owner;
            this.balance = balance;
          }
          public send(to: PubKey, sats: bigint) {
            this.addOutput(sats, to, this.balance);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'send');

      // Should NOT have get_state_script (uses addOutput instead)
      const getStateScripts = bindingsOfKind(method.body, 'get_state_script');
      expect(getStateScripts).toHaveLength(0);

      // Should have add_output
      const addOutputs = bindingsOfKind(method.body, 'add_output');
      expect(addOutputs).toHaveLength(1);
    });

    it('lowers this.addDataOutput() to add_data_output nodes', () => {
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          constructor(count: bigint) {
            super(count);
            this.count = count;
          }
          public bump(payload: ByteString) {
            this.count = this.count + 1n;
            this.addDataOutput(0n, payload);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'bump');

      const addDataOutputs = bindingsOfKind(method.body, 'add_data_output');
      expect(addDataOutputs).toHaveLength(1);

      // add_data_output carries satoshis + scriptBytes refs
      const first = addDataOutputs[0]!.value as {
        kind: 'add_data_output';
        satoshis: string;
        scriptBytes: string;
      };
      expect(first.satoshis).toMatch(/^t\d+$/);
      expect(first.scriptBytes).toMatch(/^t\d+$/);
    });

    it('includes data outputs in the continuation hash after state outputs', () => {
      const source = `
        class FT extends StatefulSmartContract {
          owner: PubKey;
          balance: bigint;
          constructor(owner: PubKey, balance: bigint) {
            super(owner, balance);
            this.owner = owner;
            this.balance = balance;
          }
          public transfer(to: PubKey, amount: bigint, sats: bigint, note: ByteString) {
            this.addOutput(sats, to, amount);
            this.addOutput(sats, this.owner, this.balance - amount);
            this.addDataOutput(0n, note);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'transfer');

      // Both addOutput and addDataOutput must be emitted
      expect(bindingsOfKind(method.body, 'add_output')).toHaveLength(2);
      expect(bindingsOfKind(method.body, 'add_data_output')).toHaveLength(1);

      // Continuation hash must cat state outputs, then the data output, then
      // the change output. Verify cat args reference data output binding.
      const addOutputRefs = bindingsOfKind(method.body, 'add_output').map(b => b.name);
      const dataOutputRefs = bindingsOfKind(method.body, 'add_data_output').map(b => b.name);
      // Issue #116: the change segment is gated on `_changeAmount != 0`, so the
      // continuation cats the `if` node's result (buildChangeOutput lives in its
      // then-branch), not buildChangeOutput directly.
      const changeIf = bindingsOfKind(method.body, 'if').find(
        b => bindingsOfKindDeep([b], 'call')
          .some(c => (c.value as { func: string }).func === 'buildChangeOutput'),
      );
      expect(changeIf).toBeDefined();
      const changeRef = changeIf!.name;

      const cats = method.body.filter(
        b => b.value.kind === 'call' && (b.value as { func: string }).func === 'cat',
      );
      // First cat: addOutput0 + addOutput1
      // Second cat: (prev) + addDataOutput
      // Third cat: (prev) + changeOutput
      expect(cats.length).toBeGreaterThanOrEqual(3);
      const firstCatArgs = (cats[0]!.value as { args: string[] }).args;
      expect(firstCatArgs).toEqual([addOutputRefs[0], addOutputRefs[1]]);
      const secondCatArgs = (cats[1]!.value as { args: string[] }).args;
      expect(secondCatArgs[1]).toBe(dataOutputRefs[0]);
      const thirdCatArgs = (cats[2]!.value as { args: string[] }).args;
      expect(thirdCatArgs[1]).toBe(changeRef);
    });

    it('supports addDataOutput with single-output state continuation', () => {
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          constructor(count: bigint) {
            super(count);
            this.count = count;
          }
          public bump(payload: ByteString) {
            this.count = this.count + 1n;
            this.addDataOutput(0n, payload);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'bump');

      // Single-output path: uses computeStateOutput, not add_output
      expect(bindingsOfKind(method.body, 'add_output')).toHaveLength(0);
      expect(bindingsOfKind(method.body, 'add_data_output')).toHaveLength(1);

      const calls = bindingsOfKind(method.body, 'call');
      const computeStateOutput = calls.find(b => (b.value as { func: string }).func === 'computeStateOutput');
      expect(computeStateOutput).toBeDefined();

      // The continuation hash composition must include the data output between
      // the state output and the change output.
      const cats = calls.filter(b => (b.value as { func: string }).func === 'cat');
      expect(cats.length).toBeGreaterThanOrEqual(2);
      const dataRef = bindingsOfKind(method.body, 'add_data_output')[0]!.name;
      const firstCatArgs = (cats[0]!.value as { args: string[] }).args;
      expect(firstCatArgs).toContain(dataRef);

      // _newAmount must be present (single-output continuation needs it)
      const newAmountParam = method.params.find(p => p.name === '_newAmount');
      expect(newAmountParam).toBeDefined();
    });

    it('supports addDataOutput on non-mutating methods', () => {
      // A method that emits a data output but does NOT mutate state: we still
      // commit the (unchanged) contract state continuation + the data output +
      // change. _newAmount is injected so the output value can be adjusted.
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          constructor(count: bigint) {
            super(count);
            this.count = count;
          }
          public ping(payload: ByteString) {
            this.addDataOutput(0n, payload);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'ping');

      expect(bindingsOfKind(method.body, 'add_data_output')).toHaveLength(1);
      // _changePKH / _changeAmount must be present
      expect(method.params.find(p => p.name === '_changePKH')).toBeDefined();
      expect(method.params.find(p => p.name === '_changeAmount')).toBeDefined();
      // _newAmount must be present
      expect(method.params.find(p => p.name === '_newAmount')).toBeDefined();
    });

    it('does not affect regular SmartContract methods', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() { assert(true); }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'm');

      // Regular SmartContract: no auto-injected check_preimage
      const checkPreimages = bindingsOfKind(method.body, 'check_preimage');
      expect(checkPreimages).toHaveLength(0);

      // No txPreimage param
      const preimageParam = method.params.find(p => p.name === 'txPreimage');
      expect(preimageParam).toBeUndefined();
    });

    // -----------------------------------------------------------------------
    // BUG: conditional addDataOutput must NOT route through multi-output path.
    //
    // A stateful method that mutates state and emits a data output ONLY on a
    // branch must keep the canonical single-output `computeStateOutput` state
    // continuation on every path. The pre-fix lowering registered the
    // conditional branch's if-expression value as `addOutputRef` (a STATE
    // output), which forced the multi-output path and dropped
    // `computeStateOutput` entirely — yielding an incorrect continuation hash.
    // -----------------------------------------------------------------------
    it('keeps single-output computeStateOutput when addDataOutput is in a branch', () => {
      const source = `
        class Foo extends StatefulSmartContract {
          amount: bigint;
          constructor(amount: bigint) {
            super(amount);
            this.amount = amount;
          }
          public pay(flag: boolean, payload: ByteString) {
            this.amount = this.amount + 1n;
            if (flag) {
              this.addDataOutput(0n, payload);
            }
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'pay');

      // No state addOutput at all — the branch contains only addDataOutput.
      expect(bindingsOfKind(method.body, 'add_output')).toHaveLength(0);

      // The single-output state continuation must still be emitted at the
      // top level (outside the if). Without the fix, the multi-output path
      // is taken and `computeStateOutput` is missing entirely.
      const calls = bindingsOfKind(method.body, 'call');
      const computeStateOutput = calls.find(
        b => (b.value as { func: string }).func === 'computeStateOutput',
      );
      expect(computeStateOutput).toBeDefined();

      // _newAmount must remain in the params list (single-output path).
      const newAmountParam = method.params.find(p => p.name === '_newAmount');
      expect(newAmountParam).toBeDefined();
    });
  });

  // ---------------------------------------------------------------------------
  // BUG REPRODUCTION: options.satoshis silently ignored by on-chain script
  // ---------------------------------------------------------------------------

  describe('single-output continuation supports _newAmount parameter', () => {
    const POOL_CONTRACT = `
      class Pool extends StatefulSmartContract {
        readonly minBet: bigint;
        totalPool: bigint;
        constructor(minBet: bigint, totalPool: bigint) {
          super(minBet, totalPool);
          this.minBet = minBet;
          this.totalPool = totalPool;
        }
        public deposit(amount: bigint, sig: Sig, depositor: PubKey) {
          assert(amount >= this.minBet);
          assert(checkSig(sig, depositor));
          this.totalPool = this.totalPool + amount;
        }
      }
    `;

    it('computeStateOutput receives 3 args (preimage, stateScript, newAmount)', () => {
      const program = lowerSource(POOL_CONTRACT);
      const method = findMethod(program, 'deposit');

      const calls = bindingsOfKind(method.body, 'call');
      const computeOutputCall = calls.find(b => (b.value as { func: string }).func === 'computeStateOutput');
      expect(computeOutputCall).toBeDefined();

      const computeArgs = (computeOutputCall!.value as { args: string[] }).args;
      expect(computeArgs).toHaveLength(3);
    });

    it('injects _newAmount as an implicit bigint parameter', () => {
      const program = lowerSource(POOL_CONTRACT);
      const method = findMethod(program, 'deposit');

      const newAmountParam = method.params.find(p => p.name === '_newAmount');
      expect(newAmountParam).toBeDefined();
      expect(newAmountParam!.type).toBe('bigint');
    });

    it('does not inject _newAmount for methods using addOutput (multi-output)', () => {
      const source = `
        class Token extends StatefulSmartContract {
          balance: bigint;
          constructor(balance: bigint) { super(balance); this.balance = balance; }
          public transfer(sendAmount: bigint) {
            assert(sendAmount <= this.balance);
            this.addOutput(1n, this.balance - sendAmount);
            this.addOutput(1n, sendAmount);
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'transfer');

      const newAmountParam = method.params.find(p => p.name === '_newAmount');
      expect(newAmountParam).toBeUndefined();
    });

    it('does not inject _newAmount for non-mutating methods', () => {
      const source = `
        class Auction extends StatefulSmartContract {
          readonly auctioneer: PubKey;
          highestBid: bigint;
          constructor(auctioneer: PubKey, highestBid: bigint) {
            super(auctioneer, highestBid);
            this.auctioneer = auctioneer;
            this.highestBid = highestBid;
          }
          public close(sig: Sig) {
            assert(checkSig(sig, this.auctioneer));
          }
        }
      `;
      const program = lowerSource(source);
      const method = findMethod(program, 'close');

      const newAmountParam = method.params.find(p => p.name === '_newAmount');
      expect(newAmountParam).toBeUndefined();
    });
  });
});

// ---------------------------------------------------------------------------
// N-345: equality on the result of a ByteString-returning builtin
// ---------------------------------------------------------------------------
//
// Pass 4 picks OP_EQUAL over OP_NUMEQUAL (and OP_CAT over OP_ADD) from a list
// of builtins that return bytes. This tier's list lacked toByteString, pack,
// sha256Compress, sha256Finalize, split and buildChangeOutput, so `===` on
// their results compiled to OP_NUMEQUAL: the numbers 0100 and 01 are both 1,
// and 80 is negative zero, so byte strings that differ compared equal.
//
// What this proves: pass 4 marks `===` / `!==` / `+` on each of those
// builtins' results as bytes, and on the @bsv/sdk interpreter (ScriptVM) the
// compiled `toByteString(a) === toByteString(b)` rejects 0100 vs 01, a 5-byte
// string vs the same string with a trailing zero byte, 80 vs empty, and two
// different 5-byte strings, and accepts two identical 5-byte strings -- while
// the pre-fix bytes (OP_NUMEQUAL) accept the first three pairs.
// What it does NOT prove: the six peer tiers' lists
// (conformance/negatives/n345-bytestring-builtin-equality-parity.test.ts pins
// every tier's bytes for these shapes), or byte-returning builtins outside
// this set.
describe('N-345: ByteString-returning builtins lower to byte equality', () => {
  const src = (body: string) => `
    class C extends SmartContract {
      constructor() { super(); }
      public m(a: ByteString, b: ByteString, x: bigint, y: bigint) {
        ${body}
      }
    }
  `;
  const resultTypeOf = (body: string, op: string): string | undefined => {
    const method = findMethod(lowerSource(src(body)), 'm');
    const bin = bindingsOfKindDeep(method.body, 'bin_op').find(b => (b.value as { op: string }).op === op);
    expect(bin).toBeDefined();
    return (bin!.value as { result_type?: string }).result_type;
  };

  for (const [body, op] of [
    ['assert(toByteString(a) === toByteString(b));', '==='],
    ['assert(toByteString(a) !== toByteString(b));', '!=='],
    ['assert(len(toByteString(a) + toByteString(b)) === x);', '+'],
    ['assert(pack(x) === pack(y));', '==='],
    ['assert(len(pack(x) + pack(y)) === x);', '+'],
    ['assert(sha256Compress(a, b) === sha256Compress(b, a));', '==='],
    ['assert(sha256Finalize(a, b, x) === sha256Finalize(b, a, x));', '==='],
    ['assert(split(a, x) === split(b, x));', '==='],
    ['assert(buildChangeOutput(a, x) === buildChangeOutput(b, x));', '==='],
  ] as const) {
    it(`marks \`${op}\` in \`${body}\` as bytes`, () => {
      expect(resultTypeOf(body, op)).toBe('bytes');
    });
  }

  it('the compiled toByteString(a) === toByteString(b) compares bytes on the @bsv/sdk interpreter', () => {
    const r = compile(`import { SmartContract, assert, ByteString, toByteString } from 'runar-lang';

class TbsTwo extends SmartContract {
  constructor() {
    super();
  }

  public unlock(a: ByteString, b: ByteString) {
    assert(toByteString(a) === toByteString(b));
  }
}
`, { fileName: 'TbsTwo.runar.ts', disableConstantFolding: true });
    expect(r.success).toBe(true);
    const fixed = r.scriptHex!;
    expect(fixed).toBe('87'); // OP_EQUAL
    const preFix = '9c'; // OP_NUMEQUAL: what this tier emitted before N-345
    const bytes = (hex: string) => Uint8Array.from((hex.match(/../g) ?? []).map((h) => Number.parseInt(h, 16)));
    const push = (h: string) => (h === '' ? '00' : (h.length / 2).toString(16).padStart(2, '0') + h);
    const accepts = (locking: string, a: string, b: string) =>
      new ScriptVM().execute(bytes(push(a) + push(b)), bytes(locking)).success;

    expect(accepts(fixed, '0102030405', '0102030405')).toBe(true);
    expect(accepts(fixed, '0102030405', '0102030406')).toBe(false);
    for (const [a, b] of [['0100', '01'], ['0102030405', '010203040500'], ['80', '']] as const) {
      expect(accepts(fixed, a, b)).toBe(false);
      // The pre-fix script accepted these byte-different pairs as equal.
      expect(accepts(preFix, a, b)).toBe(true);
    }
  });
});
