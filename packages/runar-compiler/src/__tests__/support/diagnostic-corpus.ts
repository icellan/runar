/**
 * Negative corpus for the diagnostic-coverage gate (R-101).
 *
 * One entry per diagnostic the validate / typecheck passes can emit. Each
 * entry names the diagnostic it is aimed at (`target`, a distinctive substring
 * of the message template) and carries the smallest source that provokes it.
 * The gate asserts BOTH directions:
 *
 *   - the entry actually produces the diagnostic it claims (an entry whose
 *     shape stops triggering is a dead entry, not a silent pass), and
 *   - every diagnostic site in the passes is hit by some entry, or is listed
 *     in the ratcheted baseline with a reason.
 *
 * These are TypeScript-surface sources compiled in-process by the reference
 * tier. They are deliberately NOT in `conformance/negatives/`: that corpus is
 * the seven-tier REJECTION-PARITY gate, where every fixture must be refused by
 * all seven compilers, and promoting a TS-only diagnostic there would fail
 * tiers that do not implement the same check. Coverage first, parity when a
 * shape is worth demanding of every tier.
 */

export interface CorpusEntry {
  /** Distinctive substring of the diagnostic template this entry targets. */
  target: string;
  /** Fixture name, used in failure output. */
  name: string;
  /** Source compiled by the reference tier. */
  source: string;
  /** File name passed to the parser (selects the frontend). */
  fileName?: string;
}

/** Stateless contract with one readonly bigint property and one public method. */
function stateless(body: string, opts: { imports?: string; extra?: string } = {}): string {
  const imports = opts.imports ?? 'SmartContract, assert';
  return `import { ${imports} } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }
${opts.extra ?? ''}
  public go(x: bigint) {
${body}
  }
}
`;
}

/** Stateful contract with one mutable bigint property and one public method. */
function stateful(body: string, opts: { imports?: string; extra?: string } = {}): string {
  const imports = opts.imports ?? 'StatefulSmartContract, assert';
  return `import { ${imports} } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }
${opts.extra ?? ''}
  public go(x: bigint) {
${body}
  }
}
`;
}

/** UnsafeSmartContract with one public method — the only home for `asm`. */
function unsafe(body: string, opts: { imports?: string } = {}): string {
  const imports = opts.imports ?? 'UnsafeSmartContract, assert, asm';
  return `import { ${imports} } from 'runar-lang';

export class Neg extends UnsafeSmartContract {
  constructor() {
    super();
  }

  public go(x: bigint) {
${body}
  }
}
`;
}

export const CORPUS: CorpusEntry[] = [
  // ------------------------------------------------------------------
  // 02-validate: contract shape
  // ------------------------------------------------------------------
  {
    target: "is an implicit property of StatefulSmartContract",
    name: 'declares-txPreimage',
    source: `import { StatefulSmartContract, assert, ByteString } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  count: bigint;
  txPreimage: ByteString;

  constructor(count: bigint, txPreimage: ByteString) {
    super(count, txPreimage);
    this.count = count;
    this.txPreimage = txPreimage;
  }

  public go(x: bigint) {
    this.count = this.count + x;
    assert(x > 0n);
  }
}
`,
  },
  {
    target: 'so the call has no effect',
    name: 'constructor-builtin-call',
    source: `import { StatefulSmartContract, assert, safediv } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
    safediv(1n, count);
  }

  public go(x: bigint) {
    this.count = this.count + x;
    assert(x > 0n);
  }
}
`,
  },
  {
    target: 'so it does not check the deployment arguments',
    name: 'constructor-assert',
    source: `import { StatefulSmartContract, assert } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
    assert(count > 0n);
  }

  public go(x: bigint) {
    this.count = this.count + x;
    assert(x > 0n);
  }
}
`,
  },
  {
    target: 'so it cannot add an output',
    name: 'constructor-add-output',
    source: `import { StatefulSmartContract, assert } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
    this.addOutput(1000n, count);
  }

  public go(x: bigint) {
    this.count = this.count + x;
    assert(x > 0n);
  }
}
`,
  },
  {
    target: 'only a top-level assignment of a constructor parameter to a property sets a value',
    name: 'constructor-literal-over-initializer',
    source: `import { StatefulSmartContract, assert } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  count: bigint = 0n;

  constructor() {
    super();
    this.count = 5n;
  }

  public go(x: bigint) {
    this.count = this.count + x;
    assert(x > 0n);
  }
}
`,
  },
  {
    target: 'initializer must be an array literal of literal values',
    name: 'fixed-array-initializer-not-array',
    source: `import { SmartContract, assert, FixedArray } from 'runar-lang';

export class Neg extends SmartContract {
  readonly arr: FixedArray<bigint, 2> = 7n;

  constructor() {
    super();
  }

  public go(x: bigint) {
    assert(x > 0n);
  }
}
`,
  },
  {
    target: 'must be readonly. Use StatefulSmartContract for mutable state.',
    name: 'mutable-property-in-stateless',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    target: 'has no mutable properties; consider using SmartContract',
    name: 'stateful-all-readonly',
    source: `import { StatefulSmartContract, assert } from 'runar-lang';

export class Neg extends StatefulSmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    target: "Property type 'void' is not valid",
    name: 'void-property',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: void;

  constructor(a: void) {
    super(a);
    this.a = a;
  }

  public go(x: bigint) {
    assert(x > 0n);
  }
}
`,
  },
  {
    target: "Property '*' must be assigned in the constructor",
    name: 'property-never-assigned',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
  }

  public go(x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    target: 'initialises more than one property',
    name: 'ctor-param-two-properties',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;
  readonly b: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
    this.b = a;
  }

  public go(x: bigint) {
    assert(x > this.a + this.b);
  }
}
`,
  },
  {
    target: 'is assigned more than one constructor parameter',
    name: 'property-two-ctor-params',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(p: bigint, q: bigint) {
    super(p, q);
    this.a = p;
    this.a = q;
  }

  public go(x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    target: 'does not initialise any property',
    name: 'ctor-param-unused',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint, unused: bigint) {
    super(a, unused);
    this.a = a;
  }

  public go(x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    target: 'occupies deploy-time slot',
    name: 'ctor-param-order-mismatch',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;
  readonly b: bigint;

  constructor(p: bigint, q: bigint) {
    super(p, q);
    this.b = p;
    this.a = q;
  }

  public go(x: bigint) {
    assert(x > this.a + this.b);
  }
}
`,
  },
  {
    target: 'has no public methods',
    name: 'no-public-methods',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  private go(x: bigint): bigint {
    return x + this.a;
  }
}
`,
  },
  {
    target: "Parameter '*' in method '*' cannot be a FixedArray",
    name: 'method-param-fixed-array',
    source: `import { SmartContract, assert, FixedArray } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(xs: FixedArray<bigint, 2>) {
    assert(this.a > 0n);
  }
}
`,
  },
  {
    target: "Public method '*' must end with an assert() call",
    name: 'public-method-no-trailing-assert',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(x: bigint) {
    assert(x > this.a);
    const y: bigint = x + 1n;
  }
}
`,
  },
  {
    target: 'must not use `return`',
    name: 'public-method-returns',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(x: bigint) {
    if (x > this.a) {
      return;
    }
    assert(x > 0n);
  }
}
`,
  },
  {
    // F-0040: a `return` nested in a non-trailing `if` of a private helper.
    target: 'is not the last statement executed on its path',
    name: 'private-helper-non-tail-return',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  private ok(x: bigint, y: bigint): boolean {
    if (x > 0n) {
      if (y !== this.a) {
        return false;
      }
    }
    return true;
  }

  public go(x: bigint, y: bigint) {
    assert(this.ok(x, y));
  }
}
`,
  },
  {
    target: 'Recursion detected',
    name: 'recursive-helper',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  private h(x: bigint): bigint {
    return this.h(x);
  }

  public go(x: bigint) {
    assert(this.h(x) > 0n);
  }
}
`,
  },
  {
    // N-180: 130 private helpers h0 -> h1 -> ... -> h129; `go` sits at call
    // depth 130, past MAX_CALL_DEPTH (128).
    target: "call depth of method '*' exceeds MAX_CALL_DEPTH",
    name: 'call-chain-too-deep',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

${Array.from({ length: 129 }, (_, i) => `  private h${i}(x: bigint): bigint { return this.h${i + 1}(x); }\n`).join('')}  private h129(x: bigint): bigint { return x; }

  public go(x: bigint) {
    assert(this.h0(x) > 0n);
  }
}
`,
  },

  // ------------------------------------------------------------------
  // 02-validate: statements and literals
  // ------------------------------------------------------------------
  {
    target: "Local variable '*' cannot be a FixedArray",
    name: 'local-fixed-array',
    source: stateless(
      `    const ys: FixedArray<bigint, 2> = [1n, 2n];
    assert(x > 0n);`,
      { imports: 'SmartContract, assert, FixedArray' },
    ),
  },
  {
    // F-0033, call rule (.runar.py / .rs / .go / .move). The seven-tier gate
    // is conformance/negatives/f0033-builtin-capture-by-renamed-helper.test.ts.
    target: "Private method '*' is named like a built-in function (ignoring case and underscores), so the call to '*' is ambiguous; rename the method.",
    name: 'builtin-call-captured-by-helper',
    fileName: 'Shadow.runar.py',
    source: `from runar import SmartContract, PubKey, Sig, public, assert_, check_sig


class Shadow(SmartContract):
    owner: PubKey

    def __init__(self, owner: PubKey):
        super().__init__(owner)
        self.owner = owner

    def _check_sig(self, sig: Sig, pk: PubKey) -> bool:
        return True

    @public
    def unlock(self, sig: Sig):
        assert_(check_sig(sig, self.owner))
`,
  },
  {
    // F-0029, the .runar.ts rule (type checker). The seven-tier gate is
    // conformance/negatives/f0029-builtin-captured-ts.test.ts.
    target: "Private method '*' is named like a built-in function, so the call to '*' is ambiguous; rename the method.",
    name: 'ts-builtin-call-captured-by-helper',
    fileName: 'Shadow.runar.ts',
    source: `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';

class Shadow extends SmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  private checkSig(sig: Sig, pk: PubKey): boolean {
    return true;
  }

  public unlock(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
`,
  },
  {
    // F-0033, declaration rule (.runar.zig / .runar.rb / .runar.sol / .runar.java). Same gate.
    target: "Private method '*' is named like a built-in function (ignoring case and underscores), which a .runar.* source cannot tell apart from the built-in; rename the method.",
    name: 'builtin-named-helper-declaration',
    fileName: 'Shadow.runar.rb',
    source: `require 'runar'

class Shadow < Runar::SmartContract
  prop :owner, PubKey

  def initialize(owner)
    super(owner)
    @owner = owner
  end

  runar_public sig: Sig
  def unlock(sig)
    assert check_sig(sig, @owner)
  end

  private

  params sig: Sig, pk: PubKey
  def _check_sig(sig, pk)
    true
  end
end
`,
  },
  {
    // F-0028. The seven-tier gate for this rule is
    // conformance/negatives/f0028-loop-variable-read-only.test.ts.
    target: 'inside the loop body: the loop variable is read-only',
    name: 'loop-variable-write',
    source: stateless(
      `    let s: bigint = 0n;
    for (let i = 0n; i < 4n; i++) {
      s = s + i;
      i = i + 1n;
    }
    assert(s > x + this.a);`,
    ),
  },
  {
    // F-0030. The seven-tier gate for this rule is
    // conformance/negatives/f0030-bare-property-write.test.ts.
    target: 'Assignment to undeclared variable',
    name: 'bare-property-write',
    source: stateful(
      `    count = this.count + x;
    assert(x > 0n);`,
    ),
  },
  {
    // The seven-tier gate for this rule is
    // conformance/negatives/method-named-super-parity.test.ts.
    target: "a method cannot be named 'super'",
    name: 'method-named-super',
    source: stateless(`    super(x);
    assert(x === this.a);`, { extra: '  private super(n: bigint) { assert(n > 5n); }' }),
  },
  {
    // The seven-tier gate for this rule is
    // conformance/negatives/super-call-in-method-parity.test.ts.
    target: 'super() is only valid in a constructor',
    name: 'super-call-in-method',
    source: stateless(`    super(x);
    assert(x === this.a);`),
  },
  {
    // F-0176. The seven-tier gate for this rule (and the next) is
    // conformance/negatives/f0176-duplicate-declaration-parity.test.ts.
    target: "property '*' is already declared in this contract",
    name: 'duplicate-property',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint = 1n;
  readonly a: bigint = 2n;

  constructor() {
    super();
  }

  public go(x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    target: "parameter '*' is already declared in method",
    name: 'duplicate-parameter',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public go(x: bigint, x: bigint) {
    assert(x > this.a);
  }
}
`,
  },
  {
    // F-0171. The seven-tier gate for this rule is
    // conformance/negatives/f0171-injected-param-write-parity.test.ts.
    target: 'cannot assign to compiler-injected parameter',
    name: 'injected-param-write',
    source: stateful(
      `    this.count = this.count + x;
    this.txPreimage = this.txPreimage;
    assert(x > 0n);`,
    ),
  },
  {
    // F-0172. The seven-tier gate for this rule is
    // conformance/negatives/f0172-conditional-arm-local-write-parity.test.ts.
    target: 'cannot be changed by ++/-- inside a conditional (ternary) expression arm',
    name: 'conditional-arm-local-write',
    source: stateless(
      `    let y = x;
    const z = x > 0n ? y++ : 0n;
    assert(y + z > 0n);`,
    ),
  },
  {
    // F-0034. The seven-tier gate for this rule is
    // conformance/negatives/f0034-non-lvalue-assignment-target.test.ts.
    target: 'Invalid assignment target',
    name: 'non-lvalue-assignment-target',
    source: stateful(
      `    (x > 0n ? this.count : x) = 5n;
    assert(x > 0n);`,
    ),
  },
  {
    target: 'For loop update must advance the loop variable by one',
    name: 'loop-update-non-unit',
    source: stateless(
      `    let s: bigint = 0n;
    for (let i = 0n; i < 4n; this.step(i)) {
      s = s + i;
    }
    assert(s > 0n);`,
      {
        extra: `
  private step(i: bigint): bigint {
    return i + 1n;
  }
`,
      },
    ),
  },
  {
    target: 'has odd length',
    name: 'bytestring-odd-length',
    source: stateless(
      `    const b: ByteString = '0xabc';
    assert(len(b) > 0n);`,
      { imports: 'SmartContract, assert, ByteString, len' },
    ),
  },
  {
    target: "ByteString literal '*' contains non-hex characters",
    name: 'bytestring-non-hex',
    source: stateless(
      `    const b: ByteString = '0xzz';
    assert(len(b) > 0n);`,
      { imports: 'SmartContract, assert, ByteString, len' },
    ),
  },
  {
    target: 'auto-injects checkPreimage()',
    name: 'manual-checkpreimage',
    source: stateful(
      `    this.count = this.count + x;
    assert(checkPreimage(this.txPreimage));`,
      { imports: 'StatefulSmartContract, assert, checkPreimage' },
    ),
  },
  {
    target: 'calling getStateScript() manually',
    name: 'manual-getstatescript',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = this.getStateScript();
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len' },
    ),
  },

  // ------------------------------------------------------------------
  // 03-typecheck: expressions
  // ------------------------------------------------------------------
  {
    target: 'For loop condition must be boolean',
    name: 'loop-condition-not-boolean',
    // The condition used to be the bare literal `4n`. W4 made validate refuse
    // any for-condition that is not `<iterator> <relop> <expr>`, and validate
    // runs before typecheck, so that source now stops one pass earlier and this
    // entry no longer reached the diagnostic it names. `i + 1n` satisfies the
    // new shape rule -- left IS the iterator, right IS a compile-time constant
    // -- and is still a bigint where a boolean is required, so the typecheck
    // diagnostic stays reachable from source rather than becoming dead.
    source: stateless(
      `    let s: bigint = 0n;
    for (let i = 0n; i + 1n; i++) {
      s = s + i;
    }
    assert(s > 0n);`,
    ),
  },
  {
    target: "Property '*' does not exist on the contract",
    name: 'unknown-property',
    source: stateless(`    assert(x > this.missing);`),
  },
  {
    target: 'Ternary condition must be boolean',
    name: 'ternary-condition-not-boolean',
    source: stateless(
      `    const y: bigint = x ? 1n : 2n;
    assert(y > 0n);`,
    ),
  },
  {
    target: 'Array index must be bigint',
    name: 'array-index-not-bigint',
    source: `import { SmartContract, assert, FixedArray } from 'runar-lang';

export class Neg extends SmartContract {
  readonly arr: FixedArray<bigint, 2> = [1n, 2n];

  constructor() {
    super();
  }

  public go(x: bigint) {
    assert(this.arr[true] > 0n);
  }
}
`,
  },
  {
    target: 'Array element type mismatch',
    name: 'array-element-type-mismatch',
    source: `import { SmartContract, assert, checkMultiSig, Sig, PubKey } from 'runar-lang';

export class Neg extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public go(s: Sig, x: bigint) {
    assert(checkMultiSig([s, x], [this.pk, this.pk]));
  }
}
`,
  },
  {
    target: "Operand of '!' must be boolean",
    name: 'not-operand-not-boolean',
    source: stateless(`    assert(!x);`),
  },
  {
    target: "Operand of unary '-' must be bigint",
    name: 'negate-operand-not-bigint',
    source: stateless(
      `    const b: boolean = true;
    assert(-b > 0n);`,
    ),
  },
  {
    target: "Operand of '~' must be bigint or ByteString",
    name: 'bitnot-operand-not-bigint',
    source: stateless(
      `    const b: boolean = true;
    assert(~b > 0n);`,
    ),
  },
  {
    // D12 FE-F1. The blank identifier has no type; `b[0n]` stood here until
    // F-1420 gave a byte the type bigint.
    target: 'Cannot resolve the operand types of',
    name: 'equality-operand-type-unresolved',
    source: stateless(
      `    const b: ByteString = toByteString('aa');
    assert(_ === b);`,
      { imports: 'SmartContract, assert, ByteString, toByteString' },
    ),
  },
  {
    // D12 FE-F4
    target: 'returns values of incompatible types',
    name: 'private-undeclared-return-types-do-not-unify',
    source: stateless(`    assert(this.h(x > 0n));`, { extra: `  private h(c: boolean) {\n    if (c) { return 1n; }\n    return true;\n  }\n` }),
  },
  {
    // D12 FE-F4
    target: 'which is not assignable to its declared return type',
    name: 'private-return-type-mismatch',
    source: stateless(`    assert(this.f(x));`, { extra: `  private f(v: bigint): boolean {\n    return v;\n  }\n` }),
  },
  {
    // N-511
    target: 'but does not return a value on every path',
    name: 'private-declared-return-missing-on-a-path',
    source: stateless(`    assert(this.f(x));`, { extra: `  private f(v: bigint): boolean {\n    if (v > 0n) { return true; }\n  }\n` }),
  },
  {
    // N-511
    target: 'returns a value on some paths but not on every path',
    name: 'private-undeclared-return-missing-on-a-path',
    source: stateless(`    assert(this.f(x));`, { extra: `  private f(v: bigint) {\n    if (v > 0n) { return true; }\n  }\n` }),
  },
  {
    target: 'Cannot compare',
    name: 'compare-mixed-types',
    source: stateless(
      `    const b: boolean = true;
    assert(x === b);`,
    ),
  },
  {
    target: "Left operand of '*' must be boolean",
    name: 'logical-left-not-boolean',
    source: stateless(`    assert(x && true);`),
  },
  {
    target: "Right operand of '*' must be boolean",
    name: 'logical-right-not-boolean',
    source: stateless(`    assert(true && x);`),
  },
  {
    target: "Left operand of '*' must be bigint or ByteString",
    name: 'bitwise-left-not-bigint',
    source: stateless(
      `    const b: boolean = true;
    assert((b & x) > 0n);`,
    ),
  },
  {
    target: "Right operand of '*' must be bigint or ByteString",
    name: 'bitwise-right-not-bigint',
    source: stateless(
      `    const b: boolean = true;
    assert((x & b) > 0n);`,
    ),
  },

  // ------------------------------------------------------------------
  // 03-typecheck: intrinsics
  // ------------------------------------------------------------------
  {
    target: 'getStateScript() takes no arguments',
    name: 'getstatescript-with-args',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = this.getStateScript(1n);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len' },
    ),
  },
  {
    target: 'addOutput() is only available in StatefulSmartContract',
    name: 'addoutput-in-stateless',
    source: stateless(
      `    this.addOutput(1000n, x);
    assert(x > 0n);`,
    ),
  },
  {
    target: 'writes contract state after the last addOutput() on a path',
    name: 'd27-write-after-add-output',
    source: stateful(
      `    this.addOutput(1000n, this.count + x);
    this.count = this.count + x;
    assert(x > 0n);`,
    ),
  },
  {
    target: 'declares a raw or data output on a path that reaches no addOutput()',
    name: 'f0163-raw-output-beside-auto-continuation',
    source: stateful(
      `    if (x > 0n) { this.addOutput(1000n, this.count); } else { this.addRawOutput(1000n, toByteString('51')); }
  }

  public bump() {
    this.count = this.count + 1n;`,
      { imports: 'StatefulSmartContract, assert, toByteString' },
    ),
  },
  {
    target: 'compares extractLocktime against a lower bound without pinning the locktime domain',
    name: 'd26-unpinned-height-gate',
    source: stateful(
      `    assert(extractLocktime(this.txPreimage) >= x);
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);`,
      { imports: 'StatefulSmartContract, assert, extractLocktime, extractSequence' },
    ),
  },
  {
    target: 'addRawOutput() first argument (satoshis) must be bigint',
    name: 'addrawoutput-satoshis-not-bigint',
    source: stateful(
      `    this.count = this.count + x;
    this.addRawOutput(true, 'aabb');
    assert(x > 0n);`,
    ),
  },
  {
    target: 'addDataOutput() is only available in StatefulSmartContract',
    name: 'adddataoutput-in-stateless',
    source: stateless(
      `    this.addDataOutput(1000n, 'aabb');
    assert(x > 0n);`,
    ),
  },
  {
    target: 'addDataOutput() expects 2 arguments',
    name: 'adddataoutput-arity',
    source: stateful(
      `    this.count = this.count + x;
    this.addDataOutput(1000n);
    assert(x > 0n);`,
    ),
  },
  {
    target: 'addDataOutput() first argument (satoshis) must be bigint',
    name: 'adddataoutput-satoshis-not-bigint',
    source: stateful(
      `    this.count = this.count + x;
    this.addDataOutput(true, 'aabb');
    assert(x > 0n);`,
    ),
  },
  {
    target: 'addDataOutput() second argument (scriptBytes) must be ByteString',
    name: 'adddataoutput-script-not-bytestring',
    source: stateful(
      `    this.count = this.count + x;
    this.addDataOutput(1000n, 5n);
    assert(x > 0n);`,
    ),
  },
  {
    target: "Unknown method 'this.",
    name: 'unknown-this-method',
    source: stateless(
      `    this.nope(x);
    assert(x > 0n);`,
    ),
  },
  {
    target: 'assert() expects 1 or 2 arguments',
    name: 'assert-arity',
    source: stateless(`    assert(x > 0n, 'a', 'b');`),
  },
  {
    target: 'assert() condition must be boolean',
    name: 'assert-condition-not-boolean',
    source: stateless(`    assert(x);`),
  },
  {
    target: 'checkMultiSig() expects 2 arguments',
    name: 'checkmultisig-arity',
    source: stateless(`    assert(checkMultiSig(x));`, {
      imports: 'SmartContract, assert, checkMultiSig',
    }),
  },

  // ------------------------------------------------------------------
  // 02-validate: asm() / UnsafeSmartContract
  // ------------------------------------------------------------------
  {
    target: "'asm' is only available in contracts extending UnsafeSmartContract",
    name: 'asm-in-safe-contract',
    source: stateless(
      `    asm({ body: '51', in_arity: 0, out_arity: 1 });
    assert(x > 0n);`,
      { imports: 'SmartContract, assert, asm' },
    ),
  },
  {
    target: 'asm() body must be a non-empty hex string literal',
    name: 'asm-body-empty',
    source: unsafe(`    asm({ body: '', in_arity: 0, out_arity: 1 });`),
  },
  {
    target: 'asm() body has odd hex length',
    name: 'asm-body-odd-length',
    source: unsafe(`    asm({ body: '515', in_arity: 0, out_arity: 1 });`),
  },
  {
    target: 'asm() body contains non-hex characters',
    name: 'asm-body-non-hex',
    source: unsafe(`    asm({ body: 'zz', in_arity: 0, out_arity: 1 });`),
  },
  {
    target: 'Expression-form asm<*>() must have out_arity 1',
    name: 'asm-expression-out-arity',
    source: unsafe(
      `    const v: bigint = asm<bigint>({ body: '5152', in_arity: 0, out_arity: 2 });
    assert(v > 0n);`,
    ),
  },
  {
    target: "Public method '*' must end with an assert() call or a terminal asm({...}) with out_arity 1",
    name: 'unsafe-method-no-terminal',
    source: unsafe(
      `    asm({ body: '51', in_arity: 0, out_arity: 1 });
    const v: bigint = 1n;`,
    ),
  },

  // ------------------------------------------------------------------
  // 02-validate: deploy-time slots and covenant warnings
  // ------------------------------------------------------------------
  {
    target: 'has no initializer and is not assigned a constructor parameter',
    name: 'property-no-initializer-no-param',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  readonly a: bigint;
  readonly b: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
    this.b = this.a;
  }

  public go(x: bigint) {
    assert(x > this.a + this.b);
  }
}
`,
  },
  {
    target: 'reads extractLocktime but does not assert',
    name: 'locktime-without-sequence-guard',
    source: stateful(
      `    this.count = this.count + x;
    assert(extractLocktime(this.txPreimage) > 500000n);`,
      { imports: 'StatefulSmartContract, assert, extractLocktime' },
    ),
  },

  // ------------------------------------------------------------------
  // 03-typecheck: intrinsic arity, index bounds and preimage intrinsics
  // ------------------------------------------------------------------
  {
    target: '* operator requires bigint',
    name: 'increment-not-bigint',
    source: stateless(
      `    let b: boolean = true;
    b++;
    assert(x > 0n);`,
    ),
  },
  {
    target: 'affine value',
    name: 'sig-consumed-twice',
    source: `import { SmartContract, assert, checkSig, Sig, PubKey } from 'runar-lang';

export class Neg extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public go(s: Sig) {
    assert(checkSig(s, this.pk));
    assert(checkSig(s, this.pk));
  }
}
`,
  },
  {
    target: "*() expects * argument(s), got *",
    name: 'builtin-arity',
    source: stateless(
      `    assert(len() > 0n);`,
      { imports: 'SmartContract, assert, len' },
    ),
  },
  {
    target: 'Argument * of *(): expected',
    name: 'builtin-argument-type',
    source: stateless(
      `    assert(len(true) > 0n);`,
      { imports: 'SmartContract, assert, len' },
    ),
  },
  {
    target: '*() is only available in StatefulSmartContract methods',
    name: 'requireoutput-in-stateless',
    source: stateless(
      `    requireOutputP2PKH(0n, 'aabb', 1000n);
    assert(x > 0n);`,
      { imports: 'SmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    target: '*() argument 1 (index) must be an integer literal',
    name: 'requireoutput-index-not-literal',
    source: stateful(
      `    this.count = this.count + x;
    requireOutputP2PKH(x, 'aabb', 1000n);
    assert(x > 0n);`,
      { imports: 'StatefulSmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    target: '*() argument 1 (index) must be >= 0',
    name: 'requireoutput-index-negative',
    source: stateful(
      `    this.count = this.count + x;
    requireOutputP2PKH(-1n, 'aabb', 1000n);
    assert(x > 0n);`,
      { imports: 'StatefulSmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    target: '*() argument 1 (index) must fit in int64',
    name: 'requireoutput-index-overflow',
    source: stateful(
      `    this.count = this.count + x;
    requireOutputP2PKH(99999999999999999999999999n, 'aabb', 1000n);
    assert(x > 0n);`,
      { imports: 'StatefulSmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    // W2: the bound used to be <= 1000; any literal index above 0 is refused
    // now, because `outputIndex * 34` is an output boundary only at 0.
    target: 'requireOutputP2PKH() argument 1 (outputIndex) must be 0 in v1',
    name: 'requireoutput-index-nonzero',
    source: stateful(
      `    this.count = this.count + x;
    requireOutputP2PKH(5000n, 'aabb', 1000n);
    assert(x > 0n);`,
      { imports: 'StatefulSmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    target: 'mixes requireOutputP2PKH() with addDataOutput()',
    name: 'requireoutput-mixed-with-data-output',
    source: stateful(
      `    this.count = this.count + x;
    requireOutputP2PKH(1n, 'aabb', 1000n);
    this.addDataOutput(0n, 'aabb');
    assert(x > 0n);`,
      { imports: 'StatefulSmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    target: 'calls requireOutputP2PKH(0, ...) but also mutates state',
    name: 'requireoutput-zero-with-state-mutation',
    source: stateful(
      `    this.count = this.count + x;
    requireOutputP2PKH(0n, 'aabb', 1000n);
    assert(x > 0n);`,
      { imports: 'StatefulSmartContract, assert, requireOutputP2PKH' },
    ),
  },
  {
    target: 'extractPrevOutputScript() expects 2 or 3 arguments',
    name: 'extractprevoutput-arity',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = extractPrevOutputScript(0n);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len, extractPrevOutputScript' },
    ),
  },
  {
    target: "Argument 2 of extractPrevOutputScript(): expected 'ByteString'",
    name: 'extractprevoutput-arg2-type',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = extractPrevOutputScript(0n, 5n);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len, extractPrevOutputScript' },
    ),
  },
  {
    target: 'argument 3 (prefixLen) must be an integer literal when supplied',
    name: 'extractprevoutput-prefixlen-not-literal',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = extractPrevOutputScript(0n, 'aabb', x);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len, extractPrevOutputScript' },
    ),
  },
  {
    target: 'argument 3 (prefixLen) must fit in int64',
    name: 'extractprevoutput-prefixlen-overflow',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = extractPrevOutputScript(0n, 'aabb', 99999999999999999999999999n);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len, extractPrevOutputScript' },
    ),
  },
  {
    target: 'argument 3 (prefixLen) must be >= 32',
    name: 'extractprevoutput-prefixlen-too-small',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = extractPrevOutputScript(0n, 'aabb', 2n);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len, extractPrevOutputScript' },
    ),
  },
  {
    target: 'argument 3 (prefixLen) must be <= MAX_SCRIPT_BYTES',
    name: 'extractprevoutput-prefixlen-too-large',
    source: stateful(
      `    this.count = this.count + x;
    const s: ByteString = extractPrevOutputScript(0n, 'aabb', 99999999n);
    assert(len(s) > 0n);`,
      { imports: 'StatefulSmartContract, assert, ByteString, len, extractPrevOutputScript' },
    ),
  },
  {
    // N-398: the Go-only refusal for a real builtin that this tier has no codegen for.
    target: "belongs to the * family, which is scoped to the Go tier by project policy",
    name: 'bn254-pairing-go-only-builtin',
    source: `import { SmartContract, assert, bn254Pairing } from 'runar-lang';
import type { Point } from 'runar-lang';

export class Neg extends SmartContract {
  constructor() {
    super();
  }

  public go(p: Point, x: bigint) {
    assert(bn254Pairing(p, x, x, x, x) !== undefined);
  }
}
`,
  },
  {
    // N-403: the other Go-only builtins get the same refusal as the BN254 pairing names.
    target: "belongs to the * family, which is scoped to the Go tier by project policy",
    name: 'groth16-public-input-go-only-builtin',
    source: `import { SmartContract, assert } from 'runar-lang';

export class Neg extends SmartContract {
  constructor() {
    super();
  }

  public go(x: bigint) {
    assert(groth16PublicInput(x, x) !== undefined);
  }
}
`,
  },
  {
    // F-0717: on every surface.
    target: 'comparison has no effect; did you mean assert(a == b)?',
    name: 'unused-comparison',
    fileName: 'Unused.runar.ts',
    source: `import { SmartContract, assert } from 'runar-lang';

class Unused extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) {
    a === this.k;
    assert(a > 0n);
  }
}
`,
  },
  {
    // F-0717: on every surface.
    target: "result of '*' has no effect; did you mean assert(*(...))?",
    name: 'unused-returned-comparison',
    fileName: 'Unused.runar.ts',
    source: `import { SmartContract, assert } from 'runar-lang';
class Unused extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) {
    this.same(a);
    assert(a > 0n);
  }
  private same(x: bigint): boolean { return x === this.k; }
}
`,
  },
  {
    // F-0717: on every surface.
    target: "result of '*' has no effect; use it or remove it",
    name: 'unused-builtin-value',
    fileName: 'Unused.runar.ts',
    source: `import { SmartContract, assert, abs } from 'runar-lang';
class Unused extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) {
    abs(a);
    assert(a > 0n);
  }
}
`,
  },
  {
    // F-0717: on every surface.
    target: "a call guarded by '&&', '||' or '? :' is not a statement; use an if statement",
    name: 'guarded-call',
    fileName: 'Unused.runar.ts',
    source: `import { SmartContract, assert, abs } from 'runar-lang';
class Unused extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public unlock(a: bigint) {
    a > 1n && this.check(a);
    assert(a > 0n);
  }
  private check(x: bigint) { assert(x > this.k); }
}
`,
  },
  {
    // F-0717: on every surface.
    target: 'expression value has no effect; assert it or remove it',
    name: 'unused-value',
    fileName: 'Unused.runar.zig',
    source: `const runar = @import("runar");

pub const Unused = struct {
    pub const Contract = runar.SmartContract;
    k: i64,

    pub fn init(k: i64) Unused {
        return .{ .k = k };
    }

    pub fn unlock(self: *const Unused, a: i64) void {
        const ok = a == self.k;
        !ok;
        runar.assert(a > 0);
    }
};
`,
  },
];
