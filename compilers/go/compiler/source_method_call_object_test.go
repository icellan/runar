package compiler

import "testing"

// A source whose if arms are a property write and a call to a private method.
// Lowering gives both arms the same temporary names, so in the method as a whole
// the name of the call's `@this` object is also a value's. The --ir rule S4 (ir/ref_scope.go)
// refuses that; this compiler also ran the rule on its own frontend's output and
// refused the contract, which the other six compile.
//
// Proves: the contract compiles from source. Does not prove what its script does.
func TestSourceMethodCallObjectNameReusedInSiblingArm(t *testing.T) {
	const source = `import { StatefulSmartContract } from 'runar-lang';
export class Two extends StatefulSmartContract {
  a: bigint; b: bigint;
  constructor(a: bigint, b: bigint) { super(a, b); this.a = a; this.b = b; }
  private p(x: bigint): bigint { return x + 1n; }
  public go(x: bigint, flag: bigint) { if (flag > 0n) { this.a = 1n; } else { this.b = this.p(x); } }
}
`
	if r := CompileFromSourceStrWithResult(source, "Two.runar.ts"); !r.Success {
		t.Fatalf("must compile: %v", r.Diagnostics)
	}
}
