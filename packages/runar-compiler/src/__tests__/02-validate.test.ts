import { describe, it, expect } from 'vitest';
import { parse } from '../passes/01-parse.js';
import { validate } from '../passes/02-validate.js';
import type { ValidationResult } from '../passes/02-validate.js';
import type { ContractNode } from '../ir/index.js';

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

function validateSource(source: string): ValidationResult {
  const contract = parseContract(source);
  return validate(contract);
}

function hasError(result: ValidationResult, substring: string): boolean {
  return result.errors.some(e => e.message.includes(substring));
}

// ---------------------------------------------------------------------------
// Valid contracts
// ---------------------------------------------------------------------------

const VALID_P2PKH = `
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

const VALID_COUNTER = `
class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment() {
    this.count = this.count + 1n;
  }
}
`;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Pass 2: Validate', () => {
  describe('valid contracts', () => {
    it('passes validation for a valid P2PKH contract', () => {
      const result = validateSource(VALID_P2PKH);
      expect(result.errors).toEqual([]);
    });

    it('passes validation for a valid stateful Counter contract', () => {
      const result = validateSource(VALID_COUNTER);
      expect(result.errors).toEqual([]);
    });

    it('passes validation for a contract with multiple public methods', () => {
      const source = `
        class Multi extends SmartContract {
          readonly pk1: PubKey;
          readonly pk2: PubKey;

          constructor(pk1: PubKey, pk2: PubKey) {
            super(pk1, pk2);
            this.pk1 = pk1;
            this.pk2 = pk2;
          }

          public spend1(sig: Sig) {
            assert(checkSig(sig, this.pk1));
          }

          public spend2(sig: Sig) {
            assert(checkSig(sig, this.pk2));
          }
        }
      `;
      const result = validateSource(source);
      expect(result.errors).toEqual([]);
    });

    it('passes validation when public method ends with if/else both ending in assert', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;

          constructor(pk: PubKey) {
            super(pk);
            this.pk = pk;
          }

          public m(sig: Sig, flag: boolean) {
            if (flag) {
              assert(checkSig(sig, this.pk));
            } else {
              assert(false);
            }
          }
        }
      `;
      const result = validateSource(source);
      expect(result.errors).toEqual([]);
    });
  });

  // ---------------------------------------------------------------------------
  // Public method must end with assert
  // ---------------------------------------------------------------------------

  describe('public method must end with assert', () => {
    it('reports error when public method does not end with assert()', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m(a: bigint) {
            const b: bigint = a + 1n;
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must end with an assert() call")).toBe(true);
    });

    it('reports error when public method ends with a non-assert call', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;

          constructor(pk: PubKey) {
            super(pk);
            this.pk = pk;
          }

          public m(sig: Sig) {
            checkSig(sig, this.pk);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must end with an assert() call")).toBe(true);
    });

    it('does not report error for private method without assert', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          helper(a: bigint): bigint {
            return a + 1n;
          }

          public m() {
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(result.errors).toEqual([]);
    });

    it('reports error when empty public method body', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {}
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must end with an assert() call")).toBe(true);
    });
  });

  // ---------------------------------------------------------------------------
  // Contract must have at least one public method
  // ---------------------------------------------------------------------------

  describe('no public methods', () => {
    it('reports error when no method has the public modifier', () => {
      const source = `
        class Locked extends SmartContract {
          readonly pk: PubKey;

          constructor(pk: PubKey) {
            super(pk);
            this.pk = pk;
          }

          unlock(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, 'no public methods')).toBe(true);
    });

    it('reports error when a contract has no methods at all', () => {
      const source = `
        class Empty extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, 'no public methods')).toBe(true);
    });

    it('does not report when at least one method is public', () => {
      const result = validateSource(VALID_P2PKH);
      expect(hasError(result, 'no public methods')).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------
  // For loop with non-constant bound
  // ---------------------------------------------------------------------------

  describe('for loop bounds', () => {
    it('reports error for for-loop with non-constant bound (property access)', () => {
      const source = `
        class C extends SmartContract {
          readonly n: bigint;

          constructor(n: bigint) {
            super(n);
            this.n = n;
          }

          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i < this.n; i++) {
              sum = sum + i;
            }
            assert(sum >= 0n);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "compile-time constant")).toBe(true);
    });

    it('accepts for-loop with bigint literal bound', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i < 10n; i++) {
              sum = sum + i;
            }
            assert(sum >= 0n);
          }
        }
      `;
      const result = validateSource(source);
      // Should not report "compile-time constant" error
      expect(hasError(result, "compile-time constant")).toBe(false);
    });

    it('accepts for-loop with identifier bound (treated as possibly const)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {
            const N: bigint = 10n;
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i < N; i++) {
              sum = sum + i;
            }
            assert(sum >= 0n);
          }
        }
      `;
      const result = validateSource(source);
      // Identifier is treated as potentially const, so should pass
      expect(hasError(result, "compile-time constant")).toBe(false);
    });

    it('accepts a for-loop with a non-zero start value (issue #121)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 1n; i <= 3n; i++) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, 'must start at 0')).toBe(false);
    });

    it('accepts a countdown for-loop (issue #121)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 3n; i > 0n; i--) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, 'countdown')).toBe(false);
    });

    it('accepts a zero-start counting-up for-loop', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {
            let sum: bigint = 0n;
            for (let i: bigint = 0n; i <= 3n; i++) {
              sum = sum + i;
            }
            assert(sum > 0n);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, 'must start at 0')).toBe(false);
      expect(hasError(result, 'countdown')).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------
  // Constructor must call super()
  // ---------------------------------------------------------------------------

  describe('constructor validation', () => {
    it('reports error when constructor does not call super()', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            this.x = x;
          }

          public m() {
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must call super()")).toBe(true);
    });

    it('reports error when super() is not the first statement', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            this.x = x;
            super(x);
          }

          public m() {
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must call super()")).toBe(true);
    });

    it('reports error when property is not assigned in constructor', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          readonly y: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m() {
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "Property 'y' must be assigned")).toBe(true);
    });

    it('reports no error when all properties are assigned', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          readonly y: bigint;

          constructor(x: bigint, y: bigint) {
            super(x, y);
            this.x = x;
            this.y = y;
          }

          public m() {
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(result.errors).toEqual([]);
    });
  });

  // ---------------------------------------------------------------------------
  // Property type validation
  // ---------------------------------------------------------------------------

  describe('property type validation', () => {
    it('reports error for void property type', () => {
      const source = `
        class C extends SmartContract {
          readonly x: void;

          constructor() {
            super();
            this.x = 0n;
          }

          public m() { assert(true); }
        }
      `;
      // The parse should succeed but validate should catch void property.
      // F-226: the contract is asserted unconditionally — the old
      // `if (parseResult.contract)` guard let a parser that dropped the
      // contract pass this test having asserted nothing. Proves validate
      // rejects a void property on a parsed contract; does not prove which
      // pass would catch it if the parser itself started rejecting `void`.
      const parseResult = parse(source);
      expect(parseResult.contract).not.toBeNull();
      const result = validate(parseResult.contract!);
      expect(hasError(result, "void")).toBe(true);
    });

    it('reports error when SmartContract has a non-readonly property', () => {
      const source = `
        class C extends SmartContract {
          readonly pk: PubKey;
          amount: bigint;

          constructor(pk: PubKey, amount: bigint) {
            super(pk, amount);
            this.pk = pk;
            this.amount = amount;
          }

          public m(sig: Sig) {
            assert(checkSig(sig, this.pk));
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "readonly")).toBe(true);
    });

    it('allows non-readonly properties in StatefulSmartContract', () => {
      const source = `
        class C extends StatefulSmartContract {
          count: bigint;

          constructor(count: bigint) {
            super(count);
            this.count = count;
          }

          public increment() {
            this.count = this.count + 1n;
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "readonly")).toBe(false);
    });

    it('reports error for unsupported custom type in property', () => {
      const source = `
        class C extends SmartContract {
          readonly x: SomeCustomType;

          constructor(x: SomeCustomType) {
            super(x);
            this.x = x;
          }

          public m() { assert(true); }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "Unsupported type")).toBe(true);
    });
  });

  // ---------------------------------------------------------------------------
  // Recursion detection
  // ---------------------------------------------------------------------------

  describe('recursion detection', () => {
    it('detects direct recursion', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          public m(a: bigint) {
            this.m(a);
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "Recursion detected")).toBe(true);
    });

    it('detects indirect recursion (A -> B -> A)', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          helper1(a: bigint): bigint {
            return this.helper2(a);
          }

          helper2(a: bigint): bigint {
            return this.helper1(a);
          }

          public m() {
            assert(true);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "Recursion detected")).toBe(true);
    });

    it('does not flag non-recursive method calls', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;

          constructor(x: bigint) {
            super(x);
            this.x = x;
          }

          helper(a: bigint): bigint {
            return a + 1n;
          }

          public m(a: bigint) {
            const b: bigint = this.helper(a);
            assert(b > 0n);
          }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "Recursion detected")).toBe(false);
    });
  });

  // ---------------------------------------------------------------------------
  // StatefulSmartContract validation
  // ---------------------------------------------------------------------------

  describe('StatefulSmartContract', () => {
    it('does not require public methods to end with assert()', () => {
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          constructor(count: bigint) { super(count); this.count = count; }
          public increment() { this.count++; }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must end with an assert() call")).toBe(false);
    });

    it('still requires assert-ending for regular SmartContract public methods', () => {
      const source = `
        class C extends SmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() {}
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "must end with an assert() call")).toBe(true);
    });

    it('warns when manually calling checkPreimage in StatefulSmartContract', () => {
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          constructor(count: bigint) { super(count); this.count = count; }
          public increment(txPreimage: SigHashPreimage) {
            assert(checkPreimage(txPreimage));
            this.count++;
          }
        }
      `;
      const result = validateSource(source);
      expect(result.warnings.some(w => w.message.includes('auto-injects checkPreimage'))).toBe(true);
    });

    it('warns when manually calling getStateScript in StatefulSmartContract', () => {
      const source = `
        class Counter extends StatefulSmartContract {
          count: bigint;
          constructor(count: bigint) { super(count); this.count = count; }
          public increment() {
            this.count++;
            assert(hash256(this.getStateScript()) === extractOutputHash(this.txPreimage));
          }
        }
      `;
      const result = validateSource(source);
      expect(result.warnings.some(w => w.message.includes('auto-injects state continuation'))).toBe(true);
    });

    it('warns when StatefulSmartContract has no mutable properties', () => {
      const source = `
        class C extends StatefulSmartContract {
          readonly x: bigint;
          constructor(x: bigint) { super(x); this.x = x; }
          public m() { assert(true); }
        }
      `;
      const result = validateSource(source);
      expect(result.warnings.some(w => w.message.includes('no mutable properties'))).toBe(true);
    });

    it('errors when txPreimage is declared as an explicit property', () => {
      const source = `
        class C extends StatefulSmartContract {
          count: bigint;
          txPreimage: SigHashPreimage;
          constructor(count: bigint, txPreimage: SigHashPreimage) {
            super(count, txPreimage);
            this.count = count;
            this.txPreimage = txPreimage;
          }
          public m() { this.count++; }
        }
      `;
      const result = validateSource(source);
      expect(hasError(result, "implicit property")).toBe(true);
    });
  });
});

// ---------------------------------------------------------------------------
// Contract name validation (row 98)
// ---------------------------------------------------------------------------

describe('Validator: contract name validation', () => {
  it('errors when contractName is empty (row 98)', () => {
    // Manually construct a ContractNode with an empty name (can't be produced by the parser,
    // but the validator must guard against this for robustness).
    const contract: import('../ir/index.js').ContractNode = {
      kind: 'contract',
      name: '',
      parentClass: 'SmartContract',
      properties: [],
      methods: [],
      sourceFile: 'test.runar.ts',
      constructor: {
        kind: 'method',
        name: 'constructor',
        visibility: 'public',
        params: [],
        body: [],
        sourceLocation: { file: 'test.runar.ts', line: 1, column: 0 },
      },
    };
    const result = validate(contract);
    expect(result.errors.filter(e => e.severity === 'error').map(e => e.message)).toEqual(['Contract name must not be empty']);
  });
});

// ---------------------------------------------------------------------------
// F-063: array-literal elements are walked by every validator walker
// ---------------------------------------------------------------------------
//
// `array_literal` was missing from validateExpression, collectMethodCallsInExpr,
// walkExpr and subExpressions, so anything written INSIDE `[...]` (the only
// place checkMultiSig's arguments can be written) escaped every rule those
// walkers enforce. Each test puts the offending construct in an array element
// and asserts the rule the validator already enforces outside one.
//
// Proves: the validator itself refuses these shapes (with the same diagnostic
// it gives the un-nested form). Does not prove: anything about typecheck or
// codegen — the cross-tier CLI verdicts live in conformance/negatives N99+.

describe('Validator: array-literal elements are walked (F-063)', () => {
  it('detects recursion through a self-call inside an array literal', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly pk: PubKey;
        constructor(pk: PubKey) { super(pk); this.pk = pk; }
        h(s: Sig): PubKey { assert(checkMultiSig([s], [this.h(s)])); return this.pk; }
        public unlock(s: Sig) { assert(checkMultiSig([s], [this.h(s)])); }
      }
    `);
    expect(hasError(result, 'Recursion detected')).toBe(true);
  });

  it('rejects an odd-length ByteString literal inside an array literal', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly pk: PubKey;
        constructor(pk: PubKey) { super(pk); this.pk = pk; }
        public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, toByteString('abc')])); }
      }
    `);
    expect(hasError(result, "ByteString literal 'abc' has odd length (3)")).toBe(true);
  });

  it('rejects a non-hex ByteString literal inside an array literal', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly pk: PubKey;
        constructor(pk: PubKey) { super(pk); this.pk = pk; }
        public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, toByteString('zz')])); }
      }
    `);
    expect(hasError(result, "ByteString literal 'zz' contains non-hex characters")).toBe(true);
  });

  it('rejects a readonly-property increment inside an array literal (walkExpr)', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly n: bigint;
        readonly pk: PubKey;
        constructor(n: bigint, pk: PubKey) { super(n, pk); this.n = n; this.pk = pk; }
        public unlock(s: Sig) { const a = [this.n++]; assert(checkSig(s, this.pk)); }
      }
    `);
    expect(hasError(result, "Cannot assign to readonly property 'n'")).toBe(true);
  });

  it('rejects an output intrinsic inside an array literal in a loop body (subExpressions)', () => {
    const result = validateSource(`
      class C extends StatefulSmartContract {
        count: bigint;
        constructor(count: bigint) { super(count); this.count = count; }
        public step() {
          for (let i = 0n; i < 2n; i++) {
            const a = [this.addOutput(1000n, this.count)];
          }
          assert(true);
        }
      }
    `);
    expect(hasError(result, "Output intrinsic 'addOutput'")).toBe(true);
  });
});

describe('Validator: ByteString property initializer hex validation (F-265)', () => {
  // Proves: a malformed ByteString literal used as a PROPERTY INITIALIZER is
  // caught here, at the property's own source location, instead of surviving
  // this pass and only surfacing two passes later as an opaque stack-lowering
  // error with no location. `isLiteralExpression` only checks the literal's
  // SHAPE (is it a ByteStringLiteral at all); it never validated the hex
  // FORMAT, because that check lives in `validateExpression`'s
  // `bytestring_literal` arm, which method bodies reach via the statement
  // walk but a property initializer never did.
  //
  // Does not prove: anything about Rust or any other tier (see the Rust
  // peer test in validator.rs and the cross-tier parity fixture in
  // conformance/negatives), or about non-ByteString initializer defects.

  it('rejects an odd-length ByteString literal used as a property initializer', () => {
    const result = validateSource(`
      class BadHexInit extends SmartContract {
        readonly k: ByteString = "zzz" as ByteString;
        constructor() { super(); }
        public unlock() { assert(this.k === this.k); }
      }
    `);
    expect(hasError(result, "ByteString literal 'zzz' has odd length (3)")).toBe(true);
  });

  it('rejects a non-hex (even-length) ByteString literal used as a property initializer', () => {
    const result = validateSource(`
      class BadHexInit2 extends SmartContract {
        readonly k: ByteString = "zz" as ByteString;
        constructor() { super(); }
        public unlock() { assert(this.k === this.k); }
      }
    `);
    expect(hasError(result, "ByteString literal 'zz' contains non-hex characters")).toBe(true);
  });

  it('rejects an odd-length ByteString literal inside a toByteString(...) property initializer', () => {
    const result = validateSource(`
      class BadHexInit3 extends SmartContract {
        readonly k: ByteString = toByteString('zzz');
        constructor() { super(); }
        public unlock() { assert(this.k === this.k); }
      }
    `);
    expect(hasError(result, "ByteString literal 'zzz' has odd length (3)")).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// N-325: a parameter annotated with a type name that is not a Rúnar type
// ---------------------------------------------------------------------------
//
// Proves the TS validator refuses an unknown named type on a public-method,
// private-method and constructor parameter, quoting the name, and still accepts
// `StatefulContext` (the explicit context parameter of the Zig/Go/Move stateful
// surfaces) and ordinary types. Does NOT prove the other six tiers or the other
// eight surfaces: conformance/negatives/n325-* covers those.
describe('N-325: unknown parameter type names', () => {
  it('rejects an unknown type on a public method parameter', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly t: bigint;
        constructor(t: bigint) { super(t); this.t = t; }
        public verify(a: bigint, c: TTT) { assert(a === this.t); }
      }
    `);
    expect(hasError(result, "Type 'TTT' of parameter 'c' in method 'verify' is not a Rúnar type")).toBe(true);
  });

  it('rejects an unknown type on a private method parameter', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly t: bigint;
        constructor(t: bigint) { super(t); this.t = t; }
        private helper(x: TTT): bigint { return 1n; }
        public verify(a: bigint) { assert(a === this.t); }
      }
    `);
    expect(hasError(result, "Type 'TTT' of parameter 'x' in method 'helper' is not a Rúnar type")).toBe(true);
  });

  it('rejects an unknown type on a constructor parameter', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly t: bigint;
        constructor(t: TTT) { super(t); this.t = t; }
        public verify(a: bigint) { assert(a === this.t); }
      }
    `);
    expect(hasError(result, "Type 'TTT' of parameter 't' in constructor is not a Rúnar type")).toBe(true);
  });

  it('accepts the same contract with a real type', () => {
    const result = validateSource(`
      class C extends SmartContract {
        readonly t: bigint;
        constructor(t: bigint) { super(t); this.t = t; }
        private helper(x: bigint): bigint { return 1n; }
        public verify(a: bigint, c: ByteString) { assert(a === this.t); }
      }
    `);
    expect(hasError(result, 'is not a Rúnar type')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// N-012: expression walkers cover a for-loop's init, condition AND update
// ---------------------------------------------------------------------------

// Proves: the validator's expression walker (the one behind the asm() gate)
// visits all three header slots of a `for` statement, so an `asm(...)` call
// planted in the init, condition or update of a loop in a NON-Unsafe contract
// is refused. The AST is hand-built (mutated after parsing) because the parser
// and the for-update / literal-init rules make these shapes unreachable from
// source today.
// Does not prove: that any source program can reach this; only that a future
// loosening of those rules cannot reopen the asm gate through the walker.
describe('N-012: for-loop header slots are walked', () => {
  const FOR_SOURCE = `
    class C extends SmartContract {
      readonly t: bigint;
      constructor(t: bigint) { super(t); this.t = t; }
      public verify(a: bigint) {
        let s = 0n;
        for (let i = 0n; i < 3n; i++) { s = s + a; }
        assert(s === this.t);
      }
    }
  `;
  const asmCall = () => ({
    kind: 'call_expr' as const,
    callee: { kind: 'identifier' as const, name: 'asm' },
    args: [],
  });

  for (const slot of ['init', 'condition', 'update'] as const) {
    it(`refuses asm() planted in the for-loop ${slot}`, () => {
      const contract = parseContract(FOR_SOURCE);
      const loop = contract.methods[0]!.body.find((s) => s.kind === 'for_statement');
      if (!loop || loop.kind !== 'for_statement') throw new Error('no for_statement');
      if (slot === 'init') loop.init = { ...loop.init, init: asmCall() };
      else if (slot === 'condition') loop.condition = asmCall();
      else loop.update = { kind: 'expression_statement', expression: asmCall(), sourceLocation: loop.sourceLocation };
      const result = validate(contract);
      expect(hasError(result, "'asm' is only available in contracts extending UnsafeSmartContract")).toBe(true);
    });
  }
});

// ---------------------------------------------------------------------------
// N-401: statement walkers cover a for-loop's init, condition AND update
// ---------------------------------------------------------------------------

// Proves: the validator's statement-level walkers (the method-call collector
// behind the recursion check, and the output-intrinsic search behind the
// no-addOutput-in-a-loop rule) visit all three header slots of a `for`
// statement. A `this.m()` call planted only in a loop's init, condition or
// update is seen by the call-graph (so self-recursion through a header is
// refused), and an `addOutput` planted only in a NESTED loop's header is found
// from the enclosing loop. The checkReadonlyWrites walker already visits all
// three slots; the readonly case pins that so it cannot regress.
// The AST is hand-built (mutated after parsing) because the parser and the
// for-update / literal-init rules make these shapes unreachable from source.
// Does not prove: that any source program can reach these shapes today.
describe('N-401: statement walkers visit for-loop header slots', () => {
  const thisCall = (name: string) => ({
    kind: 'call_expr' as const,
    callee: { kind: 'property_access' as const, property: name },
    args: [],
  });
  const plant = (loop: any, slot: 'init' | 'condition' | 'update', expr: any): void => {
    if (slot === 'init') loop.init = { ...loop.init, init: expr };
    else if (slot === 'condition') loop.condition = expr;
    else loop.update = { kind: 'expression_statement', expression: expr, sourceLocation: loop.sourceLocation };
  };

  const REC_SOURCE = `
    class C extends SmartContract {
      readonly t: bigint;
      constructor(t: bigint) { super(t); this.t = t; }
      public m(a: bigint) {
        let s = 0n;
        for (let i = 0n; i < 3n; i++) { s = s + a; }
        assert(s === this.t);
      }
    }
  `;
  for (const slot of ['init', 'condition', 'update'] as const) {
    it(`sees a method call planted only in the for-loop ${slot} (recursion check)`, () => {
      const contract = parseContract(REC_SOURCE);
      const loop = contract.methods[0]!.body.find((s) => s.kind === 'for_statement');
      if (!loop || loop.kind !== 'for_statement') throw new Error('no for_statement');
      plant(loop, slot, thisCall('m'));
      expect(hasError(validate(contract), 'Recursion detected')).toBe(true);
    });
  }

  const NESTED_SOURCE = `
    class C extends StatefulSmartContract {
      count: bigint;
      constructor(count: bigint) { super(count); this.count = count; }
      public m(a: bigint) {
        let s = 0n;
        for (let i = 0n; i < 3n; i++) {
          for (let j = 0n; j < 3n; j++) { s = s + a; }
        }
        this.count = s;
      }
    }
  `;
  for (const slot of ['init', 'condition', 'update'] as const) {
    it(`finds an addOutput planted only in a nested for-loop ${slot}`, () => {
      const contract = parseContract(NESTED_SOURCE);
      const outer = contract.methods[0]!.body.find((s) => s.kind === 'for_statement');
      if (!outer || outer.kind !== 'for_statement') throw new Error('no for_statement');
      const inner = outer.body.find((s) => s.kind === 'for_statement');
      if (!inner || inner.kind !== 'for_statement') throw new Error('no nested for_statement');
      plant(inner, slot, thisCall('addOutput'));
      expect(hasError(validate(contract), "Output intrinsic 'addOutput'")).toBe(true);
    });
  }

  for (const slot of ['init', 'condition', 'update'] as const) {
    it(`refuses a readonly write planted only in the for-loop ${slot}`, () => {
      const contract = parseContract(REC_SOURCE);
      const loop = contract.methods[0]!.body.find((s) => s.kind === 'for_statement');
      if (!loop || loop.kind !== 'for_statement') throw new Error('no for_statement');
      plant(loop, slot, {
        kind: 'increment_expr',
        operand: { kind: 'property_access', property: 't' },
        prefix: false,
      });
      expect(hasError(validate(contract), "Cannot assign to readonly property 't'")).toBe(true);
    });
  }
});

// ---------------------------------------------------------------------------
// N-509: a local cannot be re-declared in the same scope (spec/grammar.md).
// One scope = one statement list; the method's parameters belong to its body's
// top-level list. Shadowing in a NESTED list is not a re-declaration.
// ---------------------------------------------------------------------------

describe('N-509: same-scope re-declaration', () => {
  const REDECL = (body: string, ctor = 'super(k);\n    this.k = k;') => `
class R extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) {
    ${ctor}
  }
  public unlock(p: bigint, c: boolean) {
    ${body}
  }
}
`;
  const msg = (n: string) => `'${n}' is already declared in this scope and cannot be re-declared`;
  const errs = (src: string) => validateSource(src).errors.map((e) => e.message);

  const refused: Array<[string, string, string] | [string, string, string, string]> = [
    ['const / const', 'const a = 1n; const a = 2n; assert(a == p);', 'a'],
    ['let / let', 'let x = 1n; let x = 2n; assert(x == p);', 'x'],
    ['const / let', 'const a = 1n; let a = 2n; a = 3n; assert(a == p);', 'a'],
    ['twice inside one if branch', 'if (c) { let y = 1n; let y = 2n; assert(y == p); } assert(c);', 'y'],
    ['twice inside one else branch', 'if (c) { assert(c); } else { let y = 1n; let y = 2n; assert(y == p); }', 'y'],
    ['twice inside one loop body', 'let s = 0n; for (let i = 0n; i < 2n; i++) { let t = i; let t = i; s = s + t; } assert(s == p);', 't'],
    ['a method parameter at the top of its body', 'let p = 5n; assert(p == this.k && c);', 'p'],
    ['a constructor parameter at the top of its body', 'assert(p == this.k && c);', 'k',
      'super(k);\n    this.k = k;\n    const k = 2n;\n    assert(k > 0n);'],
  ];
  for (const [name, body, id, ctor] of refused) {
    it(`refuses ${name}`, () => {
      expect(errs(REDECL(body, ctor))).toContain(msg(id));
    });
  }

  it('reports the second declaration, once', () => {
    const r = validateSource(REDECL('const a = 1n;\n    const a = 2n;\n    assert(a == p);'));
    const hits = r.errors.filter((e) => e.message === msg('a'));
    expect(hits).toHaveLength(1);
    expect(hits[0]!.loc?.line).toBe(10);
  });

  const accepted: Array<[string, string]> = [
    ['a nested if shadowing an outer local', 'let x = 1n; if (c) { let x = 2n; assert(x == 2n); } assert(x == p);'],
    ['a nested if shadowing a parameter', 'if (c) { let p = 5n; assert(p == 5n); } assert(p == this.k);'],
    ['a local named like a property', 'const k = 5n; assert(k == p + this.k && c);'],
    ['a loop body shadowing its iterator', 'let s = 0n; for (let i = 0n; i < 2n; i++) { let i = 7n; s = s + i; } assert(s == p && c);'],
    ['sibling branches declaring the same name', 'if (c) { let y = 1n; assert(y == p); } else { let y = 2n; assert(y == p); }'],
    ['a declaration after the block that declared it ended', 'if (c) { let y = 1n; assert(y == p); } let y = 2n; assert(y == p);'],
    ['two loops with the same iterator', 'let s = 0n; for (let i = 0n; i < 2n; i++) { s = s + i; } for (let i = 0n; i < 3n; i++) { s = s + i; } assert(s == p && c);'],
  ];
  for (const [name, body] of accepted) {
    it(`accepts ${name}`, () => {
      expect(errs(REDECL(body)).filter((m) => m.includes('already declared'))).toEqual([]);
    });
  }
});
