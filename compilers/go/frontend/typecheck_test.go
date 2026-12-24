package frontend

import (
	"math/big"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Test: Valid P2PKH passes type check
// ---------------------------------------------------------------------------

func TestTypeCheck_ValidP2PKH(t *testing.T) {
	source := `
import { SmartContract, assert, PubKey, Sig, Addr, hash160, checkSig } from 'runar-lang';

class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey): void {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
`
	contract := mustParseTS(t, source)

	// Validate first (prerequisite for type check)
	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type check errors for P2PKH, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
	if tcResult.Contract == nil {
		t.Error("expected non-nil contract in type check result")
	}
}

// ---------------------------------------------------------------------------
// Test: Unknown function call (Math.floor) produces error
// ---------------------------------------------------------------------------

func TestTypeCheck_UnknownFunction_MathFloor(t *testing.T) {
	// Build an AST that calls Math.floor — this should be rejected
	contract := &ContractNode{
		Name:        "Bad",
		ParentClass: "SmartContract",
		Properties: []PropertyNode{
			{Name: "x", Type: PrimitiveType{Name: "bigint"}, Readonly: true},
		},
		Constructor: MethodNode{
			Name: "constructor",
			Params: []ParamNode{
				{Name: "x", Type: PrimitiveType{Name: "bigint"}},
			},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{
						Callee: Identifier{Name: "super"},
						Args:   []Expression{Identifier{Name: "x"}},
					},
				},
				AssignmentStmt{
					Target: PropertyAccessExpr{Property: "x"},
					Value:  Identifier{Name: "x"},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "val", Type: PrimitiveType{Name: "bigint"}},
				},
				Body: []Statement{
					// const result = Math.floor(val) — should be rejected
					VariableDeclStmt{
						Name: "result",
						Init: CallExpr{
							Callee: MemberExpr{
								Object:   Identifier{Name: "Math"},
								Property: "floor",
							},
							Args: []Expression{Identifier{Name: "val"}},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args: []Expression{
								BinaryExpr{
									Op:    "===",
									Left:  Identifier{Name: "result"},
									Right: PropertyAccessExpr{Property: "x"},
								},
							},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	foundUnknownError := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"unknown function") || strings.Contains(e.Message,"Math.floor") {
			foundUnknownError = true
			break
		}
	}
	if !foundUnknownError {
		t.Errorf("expected type check error about unknown function 'Math.floor', got errors: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: Unknown function call (console.log) produces error
// ---------------------------------------------------------------------------

func TestTypeCheck_UnknownFunction_ConsoleLog(t *testing.T) {
	contract := &ContractNode{
		Name:        "Bad",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{
						Callee: Identifier{Name: "super"},
						Args:   nil,
					},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "val", Type: PrimitiveType{Name: "bigint"}},
				},
				Body: []Statement{
					// console.log(val)
					ExpressionStmt{
						Expr: CallExpr{
							Callee: MemberExpr{
								Object:   Identifier{Name: "console"},
								Property: "log",
							},
							Args: []Expression{Identifier{Name: "val"}},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args:   []Expression{BoolLiteral{Value: true}},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	foundError := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"unknown function") || strings.Contains(e.Message,"console.log") {
			foundError = true
			break
		}
	}
	if !foundError {
		t.Errorf("expected type check error about unknown function 'console.log', got errors: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: Type mismatch in binary arithmetic operator
// ---------------------------------------------------------------------------

func TestTypeCheck_TypeMismatch_ArithmeticOnBoolean(t *testing.T) {
	contract := &ContractNode{
		Name:        "Mismatch",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{
						Callee: Identifier{Name: "super"},
						Args:   nil,
					},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "flag", Type: PrimitiveType{Name: "boolean"}},
				},
				Body: []Statement{
					// const result = flag + 1n — boolean + bigint should error
					VariableDeclStmt{
						Name: "result",
						Init: BinaryExpr{
							Op:    "+",
							Left:  Identifier{Name: "flag"},
							Right: BigIntLiteral{Value: big.NewInt(1)},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args: []Expression{
								BinaryExpr{
									Op:    "===",
									Left:  Identifier{Name: "result"},
									Right: BigIntLiteral{Value: big.NewInt(2)},
								},
							},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	foundTypeError := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"must be bigint") || strings.Contains(e.Message,"boolean") {
			foundTypeError = true
			break
		}
	}
	if !foundTypeError {
		t.Errorf("expected type check error about type mismatch (boolean used in arithmetic), got errors: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: Arithmetic contract passes type check
// ---------------------------------------------------------------------------

func TestTypeCheck_ValidArithmetic(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class Arithmetic extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public verify(a: bigint, b: bigint): void {
    const sum: bigint = a + b;
    const diff: bigint = a - b;
    const prod: bigint = a * b;
    const quot: bigint = a / b;
    const result: bigint = sum + diff + prod + quot;
    assert(result === this.target);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type check errors for Arithmetic, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Boolean logic contract passes type check
// ---------------------------------------------------------------------------

func TestTypeCheck_ValidBooleanLogic(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BoolLogic extends SmartContract {
  readonly threshold: bigint;

  constructor(threshold: bigint) {
    super(threshold);
    this.threshold = threshold;
  }

  public verify(a: bigint, b: bigint, flag: boolean): void {
    const aAbove: boolean = a > this.threshold;
    const bAbove: boolean = b > this.threshold;
    const bothAbove: boolean = aAbove && bAbove;
    const eitherAbove: boolean = aAbove || bAbove;
    const notFlag: boolean = !flag;
    assert(bothAbove || (eitherAbove && notFlag));
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type check errors for BoolLogic, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Valid StatefulSmartContract passes type check
// ---------------------------------------------------------------------------

func TestTypeCheck_ValidStateful(t *testing.T) {
	source := `
import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected valid StatefulSmartContract to pass type checking, got errors: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Built-in function with wrong argument count produces error
// ---------------------------------------------------------------------------

func TestTypeCheck_BuiltinWrongArgCount(t *testing.T) {
	source := `
import { SmartContract, assert, sha256 } from 'runar-lang';

class BadArgs extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: ByteString, b: ByteString): void {
    const h = sha256(a, b);
    assert(this.x > 0n);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for sha256 called with wrong number of args, got no errors")
	}
}

// ---------------------------------------------------------------------------
// Test: Subtype compatibility (PubKey assignable to ByteString parameter)
// ---------------------------------------------------------------------------

func TestTypeCheck_SubtypeCompatibility(t *testing.T) {
	source := `
import { SmartContract, assert, PubKey, sha256 } from 'runar-lang';

class HashCheck extends SmartContract {
  readonly expectedHash: Sha256;

  constructor(expectedHash: Sha256) {
    super(expectedHash);
    this.expectedHash = expectedHash;
  }

  public verify(pubKey: PubKey): void {
    assert(sha256(pubKey) === this.expectedHash);
  }
}
`
	contract := mustParseTS(t, source)

	// PubKey should be assignable to ByteString (sha256's parameter type)
	tcResult := TypeCheck(contract)
	// Filter out errors that are NOT about subtype/argument type issues
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"argument") && strings.Contains(e.Message,"PubKey") {
			t.Errorf("PubKey should be assignable to ByteString, but got error: %s", e.Message)
		}
	}
}

// ---------------------------------------------------------------------------
// Test: Unknown standalone function call → error
// ---------------------------------------------------------------------------

func TestTypeCheck_UnknownStandaloneFunction(t *testing.T) {
	contract := &ContractNode{
		Name:        "Bad",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{
						Callee: Identifier{Name: "super"},
						Args:   nil,
					},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params:     []ParamNode{{Name: "v", Type: PrimitiveType{Name: "bigint"}}},
				Body: []Statement{
					// unknownFunc(v) — an entirely unknown top-level function
					VariableDeclStmt{
						Name: "result",
						Init: CallExpr{
							Callee: Identifier{Name: "unknownFunc"},
							Args:   []Expression{Identifier{Name: "v"}},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args: []Expression{
								BinaryExpr{
									Op:    ">",
									Left:  Identifier{Name: "result"},
									Right: BigIntLiteral{Value: big.NewInt(0)},
								},
							},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"unknown function") || strings.Contains(e.Message,"unknownFunc") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type check error for unknown standalone function 'unknownFunc', got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: F-208 — a bound local variable used as a callee is rejected
//
// Rúnar has no first-class functions. `const f: bigint = a; const r =
// f(a, a, a);` used to fall into the "local variable" branch and return
// "<unknown>" with NO diagnostic, silently accepting the call.
// ---------------------------------------------------------------------------

func TestTypeCheck_LocalVariableCalledAsFunction(t *testing.T) {
	contract := &ContractNode{
		Name:        "Bad",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{
						Callee: Identifier{Name: "super"},
						Args:   nil,
					},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params:     []ParamNode{{Name: "a", Type: PrimitiveType{Name: "bigint"}}},
				Body: []Statement{
					// const f: bigint = a;
					VariableDeclStmt{
						Name: "f",
						Type: PrimitiveType{Name: "bigint"},
						Init: Identifier{Name: "a"},
					},
					// const r = f(a, a, a);
					VariableDeclStmt{
						Name: "r",
						Init: CallExpr{
							Callee: Identifier{Name: "f"},
							Args:   []Expression{Identifier{Name: "a"}, Identifier{Name: "a"}, Identifier{Name: "a"}},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args:   []Expression{BoolLiteral{Value: true}},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message, "not callable") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type check error for calling local variable 'f' as a function, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: ByteString arithmetic subtraction produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_ByteStringArithmetic_Error(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BSArith extends SmartContract {
  readonly x: ByteString;

  constructor(x: ByteString) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const diff = this.x - this.x;
    assert(diff === diff);
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"type") || strings.Contains(e.Message,"ByteString") || strings.Contains(e.Message,"bigint") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for ByteString used in arithmetic subtraction, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: ByteString concatenation (+) is allowed
// ---------------------------------------------------------------------------

func TestTypeCheck_ByteStringConcat_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BSConcat extends SmartContract {
  readonly x: ByteString;
  readonly y: ByteString;

  constructor(x: ByteString, y: ByteString) {
    super(x, y);
    this.x = x;
    this.y = y;
  }

  public check(): void {
    const cat = this.x + this.y;
    assert(cat === cat);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type check errors for ByteString + ByteString (OP_CAT), got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: bigint + ByteString produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_BigintPlusByteString_Error(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BIPlusBs extends SmartContract {
  readonly n: bigint;
  readonly bs: ByteString;

  constructor(n: bigint, bs: ByteString) {
    super(n, bs);
    this.n = n;
    this.bs = bs;
  }

  public check(): void {
    const r = this.n + this.bs;
    assert(r === r);
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for bigint + ByteString, got no errors")
	}
}

// ---------------------------------------------------------------------------
// Test: Sig used twice in checkSig produces affine type error
// ---------------------------------------------------------------------------

func TestTypeCheck_SigUsedTwice_Error(t *testing.T) {
	source := `
import { SmartContract, assert, Sig, PubKey, checkSig } from 'runar-lang';

class SigTwice extends SmartContract {
  readonly pubKeyHash: PubKey;

  constructor(pubKeyHash: PubKey) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public check(sig: Sig, pubKey: PubKey): void {
    assert(checkSig(sig, pubKey));
    assert(checkSig(sig, pubKey));
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"affine") || strings.Contains(e.Message,"Sig") || strings.Contains(e.Message,"once") || strings.Contains(e.Message,"linear") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected affine/linear type error for Sig used twice, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: if condition that is bigint (non-boolean) produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_IfConditionNotBoolean_Error(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class IfNonBool extends SmartContract {
  readonly n: bigint;

  constructor(n: bigint) {
    super(n);
    this.n = n;
  }

  public check(): void {
    if (this.n) {
      assert(true);
    } else {
      assert(true);
    }
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"boolean") || strings.Contains(e.Message,"condition") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for non-boolean if condition, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: assert(bigint_expr) produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_AssertNonBoolean_Error(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class AssertBigint extends SmartContract {
  readonly n: bigint;

  constructor(n: bigint) {
    super(n);
    this.n = n;
  }

  public check(): void {
    assert(this.n);
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for assert(bigint), got no errors")
	}
}

// ---------------------------------------------------------------------------
// Test: checkSig with wrong argument count produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_CheckSigWrongArgCount_Error(t *testing.T) {
	source := `
import { SmartContract, assert, Sig, PubKey, checkSig } from 'runar-lang';

class BadCheckSig extends SmartContract {
  readonly pubKeyHash: PubKey;

  constructor(pubKeyHash: PubKey) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public check(sig: Sig): void {
    assert(checkSig(sig));
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for checkSig called with 1 argument (needs 2), got no errors")
	}
}

// ---------------------------------------------------------------------------
// Test: Accessing non-existent property does not panic
// ---------------------------------------------------------------------------

func TestTypeCheck_NonExistentPropertyAccess(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class PropAccess extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    assert(this.nonExistent === this.x);
  }
}
`
	contract := mustParseTS(t, source)

	// Should not panic — either returns an error or gracefully handles
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("TypeCheck panicked on non-existent property access: %v", r)
		}
	}()

	tcResult := TypeCheck(contract)
	// Either errors or no errors is acceptable — just no panic
	t.Logf("TypeCheck result for non-existent property: errors=%v", tcResult.Errors)
}

// ---------------------------------------------------------------------------
// Test: sha256 with wrong argument count → error
// ---------------------------------------------------------------------------

func TestTypeCheck_SHA256WrongArgCount(t *testing.T) {
	contract := &ContractNode{
		Name:        "BadSHA",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "a", Type: PrimitiveType{Name: "ByteString"}},
					{Name: "b", Type: PrimitiveType{Name: "ByteString"}},
				},
				Body: []Statement{
					// sha256(a, b) — sha256 takes exactly 1 arg
					VariableDeclStmt{
						Name: "h",
						Init: CallExpr{
							Callee: Identifier{Name: "sha256"},
							Args:   []Expression{Identifier{Name: "a"}, Identifier{Name: "b"}},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args:   []Expression{BoolLiteral{Value: true}},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for sha256 called with 2 args (expects 1), got no errors")
	}
}

// ---------------------------------------------------------------------------
// Test: Bitwise AND on bigint operands is OK
// ---------------------------------------------------------------------------

func TestTypeCheck_BitwiseOnBigint_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BitwiseBigint extends SmartContract {
  readonly mask: bigint;

  constructor(mask: bigint) {
    super(mask);
    this.mask = mask;
  }

  public check(a: bigint, b: bigint): void {
    const r = a & b;
    assert(r === this.mask);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for bigint & bigint, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Bitwise AND on boolean operands produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_BitwiseOnBoolean_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "BitwiseBool",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "a", Type: PrimitiveType{Name: "boolean"}},
					{Name: "b", Type: PrimitiveType{Name: "boolean"}},
				},
				Body: []Statement{
					// a & b where both are boolean — should be an error
					VariableDeclStmt{
						Name: "r",
						Init: BinaryExpr{
							Op:    "&",
							Left:  Identifier{Name: "a"},
							Right: Identifier{Name: "b"},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args:   []Expression{BoolLiteral{Value: true}},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"boolean") || strings.Contains(e.Message,"bigint") || strings.Contains(e.Message,"&") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for boolean & boolean (bitwise on boolean), got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: Bitwise AND on ByteString operands is OK
// ---------------------------------------------------------------------------

func TestTypeCheck_BitwiseOnByteString_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BitwiseBS extends SmartContract {
  readonly mask: ByteString;

  constructor(mask: ByteString) {
    super(mask);
    this.mask = mask;
  }

  public check(a: ByteString, b: ByteString): void {
    const r = a & b;
    assert(r === this.mask);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for ByteString & ByteString, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Bitwise NOT on ByteString is OK
// ---------------------------------------------------------------------------

func TestTypeCheck_BitwiseNotOnByteString_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BitwiseNotBS extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(a: ByteString): void {
    const r = ~a;
    assert(r === this.expected);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for ~ByteString, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Logical NOT on boolean is OK
// ---------------------------------------------------------------------------

func TestTypeCheck_LogicalNotOnBoolean_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class LogicalNotBool extends SmartContract {
  readonly flag: boolean;

  constructor(flag: boolean) {
    super(flag);
    this.flag = flag;
  }

  public check(a: boolean): void {
    const r = !a;
    assert(r === this.flag);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for !boolean, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Logical NOT on bigint produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_LogicalNotOnBigint_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "LogicalNotBigint",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "a", Type: PrimitiveType{Name: "bigint"}},
				},
				Body: []Statement{
					// !a where a is bigint — should error
					VariableDeclStmt{
						Name: "r",
						Init: UnaryExpr{
							Op:      "!",
							Operand: Identifier{Name: "a"},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args:   []Expression{Identifier{Name: "r"}},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"boolean") || strings.Contains(e.Message,"bigint") || strings.Contains(e.Message,"!") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for !bigint (logical not on non-boolean), got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test: Unary minus on bigint is OK
// ---------------------------------------------------------------------------

func TestTypeCheck_UnaryMinusOnBigint_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class UnaryMinus extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public check(a: bigint): void {
    const r = -a;
    assert(r === this.target);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for -bigint, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: assert with 2 args (condition + message) is OK
// ---------------------------------------------------------------------------

func TestTypeCheck_AssertWithMessage_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class AssertMsg extends SmartContract {
  readonly n: bigint;

  constructor(n: bigint) {
    super(n);
    this.n = n;
  }

  public check(val: bigint): void {
    assert(val === this.n, "values must match");
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for assert(cond, msg), got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Comparing bigint === ByteString produces type error
// ---------------------------------------------------------------------------

func TestTypeCheck_IncompatibleEquality_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "IncompatEq",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{
					Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil},
				},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "n", Type: PrimitiveType{Name: "bigint"}},
					{Name: "bs", Type: PrimitiveType{Name: "ByteString"}},
				},
				Body: []Statement{
					// n === bs — comparing bigint with ByteString
					VariableDeclStmt{
						Name: "r",
						Init: BinaryExpr{
							Op:    "===",
							Left:  Identifier{Name: "n"},
							Right: Identifier{Name: "bs"},
						},
					},
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args:   []Expression{Identifier{Name: "r"}},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"compare") || strings.Contains(e.Message,"bigint") || strings.Contains(e.Message,"ByteString") || strings.Contains(e.Message,"===") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for bigint === ByteString, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test T4: typecheck — valid hash function calls pass
// ---------------------------------------------------------------------------

func TestTypeCheck_ValidHashFunctionCalls(t *testing.T) {
	source := `
import { SmartContract, assert, PubKey, sha256 } from 'runar-lang';

class HashTest extends SmartContract {
  readonly expected: Sha256;

  constructor(expected: Sha256) {
    super(expected);
    this.expected = expected;
  }

  public verify(pk: PubKey): void {
    const h = sha256(pk);
    assert(h === this.expected);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for sha256(pk), got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T5: typecheck — checkSig: wrong first arg type rejected
//
// N-104: this used to pass a ByteString where a Sig is expected. That is a
// move WITHIN the ByteString family, and the reference tier
// (packages/runar-compiler/src/passes/03-typecheck.ts) accepts it — measured
// directly: `checkSig(someBytes, pk)` with `someBytes: ByteString` compiles
// under TS, rust and zig. This tier rejected it only because its `isSubtype`
// was missing the family's other direction, so the assertion was pinning the
// divergence rather than the language. The wrong-type case is now a
// CROSS-family one (bigint in a Sig slot), which every tier including the
// reference refuses.
// ---------------------------------------------------------------------------

func TestTypeCheck_CheckSigWrongFirstArgType_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "BadCheckSigFirst",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil}},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "someBytes", Type: PrimitiveType{Name: "bigint"}},
					{Name: "pubkey", Type: PrimitiveType{Name: "PubKey"}},
				},
				Body: []Statement{
					// checkSig(someBytes, pubkey) — first arg is bigint, not Sig
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args: []Expression{
								CallExpr{
									Callee: Identifier{Name: "checkSig"},
									Args:   []Expression{Identifier{Name: "someBytes"}, Identifier{Name: "pubkey"}},
								},
							},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"Sig") || strings.Contains(e.Message,"argument") || strings.Contains(e.Message,"type") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for checkSig(bigint, PubKey) — first arg must be Sig, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test T6: typecheck — checkSig: second arg not PubKey rejected
//
// N-104: same correction as T5. A ByteString in a PubKey slot is a move within
// the ByteString family, which the reference tier accepts; the cross-family
// case (bigint) is what every tier refuses.
// ---------------------------------------------------------------------------

func TestTypeCheck_CheckSigWrongSecondArgType_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "BadCheckSigSecond",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil}},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "sig", Type: PrimitiveType{Name: "Sig"}},
					{Name: "bytes", Type: PrimitiveType{Name: "bigint"}},
				},
				Body: []Statement{
					// checkSig(sig, bytes) — second arg is bigint, not PubKey
					ExpressionStmt{
						Expr: CallExpr{
							Callee: Identifier{Name: "assert"},
							Args: []Expression{
								CallExpr{
									Callee: Identifier{Name: "checkSig"},
									Args:   []Expression{Identifier{Name: "sig"}, Identifier{Name: "bytes"}},
								},
							},
						},
					},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"PubKey") || strings.Contains(e.Message,"argument") || strings.Contains(e.Message,"type") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for checkSig(Sig, bigint) — second arg must be PubKey, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test T10: typecheck — bigint subtraction allowed
// ---------------------------------------------------------------------------

func TestTypeCheck_BigintSubtraction_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class SubTest extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public verify(a: bigint, b: bigint): void {
    const diff: bigint = a - b;
    assert(diff === this.target);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for bigint subtraction, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T11: typecheck — bigint multiplication and division allowed
// ---------------------------------------------------------------------------

func TestTypeCheck_BigintMulDiv_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class MulDivTest extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public verify(a: bigint, b: bigint): void {
    const prod: bigint = a * b;
    const quot: bigint = a / b;
    assert(prod === this.target);
    assert(quot === this.target);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for bigint * and /, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T16: typecheck — mixed bigint & ByteString in bitwise op rejected
// ---------------------------------------------------------------------------

func TestTypeCheck_MixedBitwiseBigintByteString_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "MixedBitwise",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil}},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "n", Type: PrimitiveType{Name: "bigint"}},
					{Name: "bs", Type: PrimitiveType{Name: "ByteString"}},
				},
				Body: []Statement{
					// 1n & bs — bigint & ByteString is an error
					VariableDeclStmt{
						Name: "r",
						Init: BinaryExpr{
							Op:    "&",
							Left:  Identifier{Name: "n"},
							Right: Identifier{Name: "bs"},
						},
					},
					ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{BoolLiteral{Value: true}}}},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for bigint & ByteString (mixed bitwise types), got no errors")
	}
}

// ---------------------------------------------------------------------------
// Test T18: typecheck — PubKey + ByteString (byte subtype concat) allowed
// ---------------------------------------------------------------------------

func TestTypeCheck_PubKeyPlusByteString_OK(t *testing.T) {
	source := `
import { SmartContract, assert, PubKey } from 'runar-lang';

class ConcatTest extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public verify(pubkey: PubKey, extra: ByteString): void {
    const cat = pubkey + extra;
    assert(cat === this.expected);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for PubKey + ByteString (subtype concat), got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T20: typecheck — comparison operators return boolean (usable in assert)
// ---------------------------------------------------------------------------

func TestTypeCheck_ComparisonInAssert_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class CmpTest extends SmartContract {
  readonly limit: bigint;

  constructor(limit: bigint) {
    super(limit);
    this.limit = limit;
  }

  public verify(a: bigint, b: bigint): void {
    assert(a > b);
    assert(a >= b);
    assert(a < b);
    assert(a <= b);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for comparison operators in assert, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T21: typecheck — equality === returns boolean
// ---------------------------------------------------------------------------

func TestTypeCheck_EqualityInAssert_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class EqTest extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public verify(a: bigint): void {
    assert(a === this.target);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for a === b in assert, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T24: typecheck — bigint in logical operator rejected
// ---------------------------------------------------------------------------

func TestTypeCheck_BigintInLogicalAnd_Error(t *testing.T) {
	contract := &ContractNode{
		Name:        "LogicalBigint",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{},
		Constructor: MethodNode{
			Name:   "constructor",
			Params: []ParamNode{},
			Body: []Statement{
				ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: nil}},
			},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params: []ParamNode{
					{Name: "a", Type: PrimitiveType{Name: "bigint"}},
					{Name: "b", Type: PrimitiveType{Name: "bigint"}},
				},
				Body: []Statement{
					// 1n && 2n — bigints in logical && should be an error
					VariableDeclStmt{
						Name: "r",
						Init: BinaryExpr{
							Op:    "&&",
							Left:  Identifier{Name: "a"},
							Right: Identifier{Name: "b"},
						},
					},
					ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "assert"}, Args: []Expression{Identifier{Name: "r"}}}},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"boolean") || strings.Contains(e.Message,"&&") || strings.Contains(e.Message,"bigint") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for bigint && bigint (logical op requires boolean), got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test T29: typecheck — assigning wrong type to declared variable rejected
// ---------------------------------------------------------------------------

func TestTypeCheck_WrongTypeAssignment_Error(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class WrongAssign extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y: bigint = true;
    assert(y === this.x);
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"boolean") || strings.Contains(e.Message,"bigint") || strings.Contains(e.Message,"type") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected type error for const x: bigint = true (type mismatch), got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Test T32: typecheck — this.x resolves to property type (no error)
// ---------------------------------------------------------------------------

func TestTypeCheck_ThisPropertyResolves_OK(t *testing.T) {
	source := `
import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';

class PropAccess extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig): void {
    assert(checkSig(sig, this.pk));
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for this.pk access, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T39: typecheck — non-affine type (PubKey) can be reused freely
// ---------------------------------------------------------------------------

func TestTypeCheck_PubKeyReused_OK(t *testing.T) {
	source := `
import { SmartContract, assert, PubKey, Sig, checkSig } from 'runar-lang';

class ReuseKey extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig1: Sig, sig2: Sig): void {
    assert(checkSig(sig1, this.pk));
    assert(checkSig(sig2, this.pk));
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)

	// PubKey is not an affine type — it can be used multiple times
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"affine") || strings.Contains(e.Message,"once") || (strings.Contains(e.Message,"PubKey") && strings.Contains(e.Message,"consumed")) {
			t.Errorf("expected PubKey to be reusable, but got affine/linear error: %s", e.Message)
		}
	}
}

// ---------------------------------------------------------------------------
// Test T43: typecheck — known Rúnar builtins allowed
// ---------------------------------------------------------------------------

func TestTypeCheck_KnownBuiltinsAllowed(t *testing.T) {
	source := `
import { SmartContract, assert, abs, min } from 'runar-lang';

class BuiltinTest extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public verify(a: bigint, b: bigint): void {
    const absA = abs(a);
    const minVal = min(a, b);
    assert(absA === this.target);
    assert(minVal === this.target);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for known Rúnar builtins abs/min, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test T44: typecheck — split builtin allowed on ByteString
// NOTE: split is not in builtinFunctions map → this test documents expected
// behavior. It currently fails (source bug — T44 source bug).
// ---------------------------------------------------------------------------

func TestTypeCheck_SplitBuiltinOnByteString_OK(t *testing.T) {
	source := `
import { SmartContract, assert, ByteString } from 'runar-lang';

class SplitTest extends SmartContract {
  readonly data: ByteString;

  constructor(data: ByteString) {
    super(data);
    this.data = data;
  }

  public check(pos: bigint): void {
    const left = split(this.data, pos);
    assert(left === this.data);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)

	// split() must not produce an "unknown function" error
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"split") && strings.Contains(e.Message,"unknown") {
			t.Errorf("split() was rejected as unknown function: %s", e.Message)
		}
	}
}

// ---------------------------------------------------------------------------
// Test T45: typecheck — private contract method calls allowed
// ---------------------------------------------------------------------------

func TestTypeCheck_PrivateMethodCallAllowed(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class PrivateMethod extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  private helper(a: bigint): bigint {
    return a + 1n;
  }

  public check(val: bigint): void {
    const r = this.helper(val);
    assert(r === this.x);
  }
}
`
	contract := mustParseTS(t, source)

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}

	tcResult := TypeCheck(contract)

	// Calling a private method should not produce an "unknown function" error
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"unknown") && (strings.Contains(e.Message,"helper") || strings.Contains(e.Message,"method")) {
			t.Errorf("expected private method call to be allowed, but got unknown-function error: %s", e.Message)
		}
	}
}

// ---------------------------------------------------------------------------
// Test: SigHashPreimage used in two checkPreimage calls → affine error
// ---------------------------------------------------------------------------

func TestTypeCheck_SigHashPreimageUsedTwice_Error(t *testing.T) {
	source := `
import { SmartContract, assert, SigHashPreimage, checkPreimage } from 'runar-lang';

class PreimageTwice extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(preimage: SigHashPreimage): void {
    assert(checkPreimage(preimage));
    assert(checkPreimage(preimage));
  }
}
`
	contract := mustParseTS(t, source)

	tcResult := TypeCheck(contract)

	found := false
	for _, e := range tcResult.Errors {
		if strings.Contains(e.Message,"affine") || strings.Contains(e.Message,"consumed") || strings.Contains(e.Message,"SigHashPreimage") || strings.Contains(e.Message,"once") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected affine/linear type error for SigHashPreimage used twice in checkPreimage, got: %v", tcResult.Errors)
	}
}

// ---------------------------------------------------------------------------
// Row 110: Inequality (!==) returns boolean → no errors
// ---------------------------------------------------------------------------

func TestTypeCheck_Inequality_OK(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class Test extends SmartContract {
  readonly x: bigint;
  constructor(x: bigint) { super(x); this.x = x; }
  public check(v: bigint): void {
    assert(v !== this.x);
  }
}
`
	contract := mustParseTS(t, source)
	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}
	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for !==, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Row 122: Sig used once → valid (no affine error)
// ---------------------------------------------------------------------------

func TestTypeCheck_SigUsedOnce_OK(t *testing.T) {
	source := `
import { SmartContract, assert, Sig, PubKey, checkSig } from 'runar-lang';

class Test extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(sig: Sig): void {
    assert(checkSig(sig, this.pk));
  }
}
`
	contract := mustParseTS(t, source)
	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}
	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for Sig used once, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Row 126: sha256 with wrong argument type → error
// ---------------------------------------------------------------------------

func TestTypeCheck_SHA256WrongArgType_Error(t *testing.T) {
	// sha256 expects ByteString, not bigint
	contract := &ContractNode{
		Name:        "Bad",
		ParentClass: "SmartContract",
		Properties:  []PropertyNode{{Name: "x", Type: PrimitiveType{Name: "bigint"}, Readonly: true}},
		Constructor: MethodNode{
			Name:       "constructor",
			Visibility: "private",
			Body: []Statement{
				ExpressionStmt{Expr: CallExpr{Callee: Identifier{Name: "super"}, Args: []Expression{Identifier{Name: "x"}}}},
				AssignmentStmt{Target: PropertyAccessExpr{Property: "x"}, Value: Identifier{Name: "x"}},
			},
			Params: []ParamNode{{Name: "x", Type: PrimitiveType{Name: "bigint"}}},
		},
		Methods: []MethodNode{
			{
				Name:       "check",
				Visibility: "public",
				Params:     []ParamNode{{Name: "n", Type: PrimitiveType{Name: "bigint"}}},
				Body: []Statement{
					// const h = sha256(n) — n is bigint, sha256 expects ByteString
					VariableDeclStmt{
						Name: "h",
						Type: PrimitiveType{Name: "Sha256"},
						Init: CallExpr{
							Callee: Identifier{Name: "sha256"},
							Args:   []Expression{Identifier{Name: "n"}},
						},
					},
					ExpressionStmt{Expr: CallExpr{
						Callee: Identifier{Name: "assert"},
						Args:   []Expression{BoolLiteral{Value: true}},
					}},
				},
			},
		},
	}

	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) == 0 {
		t.Error("expected type error for sha256(bigint), got no errors")
	}
}

// ---------------------------------------------------------------------------
// Row 145: num2bin argument types pass type check
// ---------------------------------------------------------------------------

func TestTypeCheck_Num2Bin_OK(t *testing.T) {
	source := `
import { SmartContract, assert, ByteString, num2bin } from 'runar-lang';

class Test extends SmartContract {
  readonly expected: ByteString;
  constructor(e: ByteString) { super(e); this.expected = e; }
  public check(n: bigint, size: bigint): void {
    const result: ByteString = num2bin(n, size);
    assert(result === this.expected);
  }
}
`
	contract := mustParseTS(t, source)
	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}
	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for num2bin(bigint, bigint), got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Row 146: Different Sigs (sig1, sig2) each used once → no affine error
// ---------------------------------------------------------------------------

func TestTypeCheck_DifferentSigs_OK(t *testing.T) {
	source := `
import { SmartContract, assert, Sig, PubKey, checkSig } from 'runar-lang';

class MultiSig extends SmartContract {
  readonly pk1: PubKey;
  readonly pk2: PubKey;
  constructor(pk1: PubKey, pk2: PubKey) { super(pk1, pk2); this.pk1 = pk1; this.pk2 = pk2; }
  public unlock(sig1: Sig, sig2: Sig): void {
    assert(checkSig(sig1, this.pk1));
    assert(checkSig(sig2, this.pk2));
  }
}
`
	contract := mustParseTS(t, source)
	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}
	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for two distinct Sigs used once each, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// Test: Contract with a Point-typed property typechecks cleanly (T-12).
// Mirrors the TS coverage in packages/runar-compiler/src/__tests__/ec.test.ts.
// ---------------------------------------------------------------------------

func TestTypeCheck_PointProperty(t *testing.T) {
	source := `
import { SmartContract, assert, Point, ecOnCurve } from 'runar-lang';

class EcOnCurveTest extends SmartContract {
  readonly p: Point;

  constructor(p: Point) {
    super(p);
    this.p = p;
  }

  public verify(): void {
    assert(ecOnCurve(this.p));
  }
}
`
	contract := mustParseTS(t, source)

	// Surface the property type in the AST so a regression that drops Point
	// from the recognized type set (parser.go:354-356 TS peer) surfaces here.
	if len(contract.Properties) != 1 {
		t.Fatalf("expected 1 property, got %d", len(contract.Properties))
	}
	prop := contract.Properties[0]
	if prop.Name != "p" {
		t.Fatalf("expected property name p, got %q", prop.Name)
	}
	prim, ok := prop.Type.(PrimitiveType)
	if !ok {
		t.Fatalf("expected PrimitiveType for Point property, got %T", prop.Type)
	}
	if prim.Name != "Point" {
		t.Fatalf("expected property type Point, got %q", prim.Name)
	}

	valResult := Validate(contract)
	if len(valResult.Errors) > 0 {
		t.Fatalf("validation failed: %s", strings.Join(valResult.ErrorStrings(), "; "))
	}
	tcResult := TypeCheck(contract)
	if len(tcResult.Errors) > 0 {
		t.Errorf("expected no type errors for Point-typed property, got: %s", strings.Join(tcResult.ErrorStrings(), "; "))
	}
}

// ---------------------------------------------------------------------------
// F-063: inferExprType walks array-literal elements
// ---------------------------------------------------------------------------
//
// inferExprType had no ArrayLiteralExpr case, so every array literal typed as
// "<unknown>" — which isSubtype accepts against anything — and its elements
// were never visited. checkMultiSig's per-argument subtype check was therefore
// vacuous, and a call nested in an element never reached checkCallExpr, so the
// "only Rúnar built-ins" rule did not fire for it.
//
// Proves: TypeCheck refuses each shape with the TS reference's diagnostic (or
// the tier's existing unknown-function diagnostic). Does not prove: CLI exit
// status or cross-tier parity (conformance/negatives N99+).

func typeCheckSourceF063(t *testing.T, source, fileName string) *TypeCheckResult {
	t.Helper()
	pr := ParseSource([]byte(source), fileName)
	if len(pr.Errors) > 0 || pr.Contract == nil {
		t.Fatalf("parse failed: %v", pr.ErrorStrings())
	}
	if v := Validate(pr.Contract); len(v.Errors) > 0 {
		t.Fatalf("validation failed: %v", v.ErrorStrings())
	}
	return TypeCheck(pr.Contract)
}

func requireTypeError(t *testing.T, result *TypeCheckResult, substr string) {
	t.Helper()
	for _, e := range result.Errors {
		if strings.Contains(e.Message, substr) {
			return
		}
	}
	t.Fatalf("expected a type error containing %q, got: %v", substr, result.ErrorStrings())
}

// The brief's testable assertion, on the Go DSL surface.
func TestTypeCheck_F063_UnknownFunctionInsideArrayLiteral_GoSurface(t *testing.T) {
	result := typeCheckSourceF063(t, `package contract

import "runar"

type C struct {
	runar.SmartContract
	Pk runar.PubKey `+"`runar:\"readonly\"`"+`
}

func (c *C) Unlock(sig runar.Sig) {
	runar.Assert(runar.CheckMultiSig([1]runar.Sig{sig}, [2]runar.PubKey{c.Pk, totallyBogusFunction(1)}))
}
`, "C.runar.go")
	requireTypeError(t, result, "unknown function 'totallyBogusFunction'")
}

func TestTypeCheck_F063_UnknownFunctionInsideArrayLiteral(t *testing.T) {
	result := typeCheckSourceF063(t, `
class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, totallyBogusFunction(1n)])); }
}
`, "C.runar.ts")
	requireTypeError(t, result, "unknown function 'totallyBogusFunction'")
}

func TestTypeCheck_F063_ArrayElementTypeMismatch(t *testing.T) {
	result := typeCheckSourceF063(t, `
class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, 1n])); }
}
`, "C.runar.ts")
	requireTypeError(t, result, "Array element type mismatch: expected 'PubKey', got 'bigint'")
}

func TestTypeCheck_F063_CheckMultiSigWrongArrayTypes(t *testing.T) {
	result := typeCheckSourceF063(t, `
class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public unlock(s: Sig) { assert(checkMultiSig([1n], [2n, 3n])); }
}
`, "C.runar.ts")
	requireTypeError(t, result, "expected 'Sig[]', got 'bigint[]'")
	requireTypeError(t, result, "expected 'PubKey[]', got 'bigint[]'")
}

// Positive control: a well-typed checkMultiSig still typechecks cleanly, so the
// refusals above are discrimination, not a blanket rejection of array literals.
func TestTypeCheck_F063_WellTypedCheckMultiSigAccepted(t *testing.T) {
	result := typeCheckSourceF063(t, `
class C extends SmartContract {
  readonly pk: PubKey;
  readonly pk2: PubKey;
  constructor(pk: PubKey, pk2: PubKey) { super(pk, pk2); this.pk = pk; this.pk2 = pk2; }
  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, this.pk2])); }
}
`, "C.runar.ts")
	if len(result.Errors) > 0 {
		t.Fatalf("expected no type errors, got: %v", result.ErrorStrings())
	}
}

// TestTypeCheck_F110_AffineConsumptionInRepeatingLoop: a bounded loop is
// unrolled count times, so an affine value bound outside a loop that runs two
// or more times and consumed in its body is consumed once per iteration. It
// must get the same diagnostic as a sequential double use. Single-iteration
// loops stay legal. Proves the type checker's verdict only; it does not cover
// consumption inside private helpers (the affine check is intra-method).
func TestTypeCheck_F110_AffineConsumptionInRepeatingLoop(t *testing.T) {
	cases := []struct {
		name, params, body, want string
	}{
		{"loop2", "sig: Sig", "for (let i = 0n; i < 2n; i++) { assert(checkSig(sig, this.pk)); }", "affine value 'sig' has already been consumed"},
		{"countdown3", "preimage: SigHashPreimage", "for (let i = 3n; i > 0n; i--) { assert(checkPreimage(preimage)); }", "affine value 'preimage' has already been consumed"},
		{"aliasInBody", "sig: Sig", "for (let i = 0n; i <= 1n; i++) { const s: Sig = sig; assert(checkSig(s, this.pk)); }", "affine value 's' has already been consumed"},
		{"nestedInner1", "sig: Sig", "for (let i = 0n; i < 2n; i++) { for (let j = 0n; j < 1n; j++) { assert(checkSig(sig, this.pk)); } }", "affine value 'sig' has already been consumed"},
		{"priorThenLoop1", "sig: Sig", "assert(checkSig(sig, this.pk)); for (let i = 0n; i < 1n; i++) { assert(checkSig(sig, this.pk)); }", "affine value 'sig' has already been consumed"},
		{"loop1", "sig: Sig", "for (let i = 0n; i < 1n; i++) { assert(checkSig(sig, this.pk)); }", ""},
		{"nestedSingle", "sig: Sig", "for (let i = 5n; i >= 5n; i--) { for (let j = 0n; j <= 0n; j++) { assert(checkSig(sig, this.pk)); } }", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			source := `
import { SmartContract, assert, Sig, SigHashPreimage, PubKey, checkSig, checkPreimage } from 'runar-lang';

class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public m(` + c.params + `) {
    ` + c.body + `
    assert(true);
  }
}
`
			res := TypeCheck(mustParseTS(t, source))
			if c.want == "" {
				if len(res.Errors) > 0 {
					t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
				}
				return
			}
			for _, e := range res.Errors {
				if strings.Contains(e.Message, c.want) {
					return
				}
			}
			t.Fatalf("expected %q, got: %v", c.want, res.ErrorStrings())
		})
	}
}

// TestTypeCheck_F222_AffineConsumptionAcrossIfElseArms: the then and else arms
// of an if are mutually exclusive, so a Sig consumed once in each arm is
// consumed once on every path and must typecheck. Every shape where some path
// consumes twice (an arm plus after the if, before plus an arm, twice in one
// arm, once per arm inside a 2-iteration loop) must still be refused. Proves
// the type checker's verdict only; the ternary form is not an if statement and
// is untouched.
func TestTypeCheck_F222_AffineConsumptionAcrossIfElseArms(t *testing.T) {
	const double = "affine value 'sig' has already been consumed"
	cases := []struct {
		name, body, want string
	}{
		{"oncePerArm", "if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); }", ""},
		{"aliasInOneArm", "if (flag) { const a: Sig = sig; assert(checkSig(a, this.pk)); } else { assert(checkSig(sig, this.pk)); }", ""},
		{"nestedOncePerArm", "if (flag) { assert(checkSig(sig, this.pk)); } else { if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); } }", ""},
		{"thenThenAfter", "if (flag) { assert(checkSig(sig, this.pk)); } assert(checkSig(sig, this.pk));", double},
		{"elseThenAfter", "if (flag) { assert(true); } else { assert(checkSig(sig, this.pk)); } assert(checkSig(sig, this.pk));", double},
		{"bothThenAfter", "if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); } assert(checkSig(sig, this.pk));", double},
		{"nestedThenAfter", "if (flag) { if (flag) { assert(checkSig(sig, this.pk)); } } else { assert(true); } assert(checkSig(sig, this.pk));", double},
		{"aliasThenAfter", "const a: Sig = sig; if (flag) { assert(checkSig(a, this.pk)); } else { assert(true); } assert(checkSig(sig, this.pk));", double},
		{"beforeThenArm", "assert(checkSig(sig, this.pk)); if (flag) { assert(checkSig(sig, this.pk)); }", double},
		{"twiceInThen", "if (flag) { assert(checkSig(sig, this.pk)); assert(checkSig(sig, this.pk)); } else { assert(true); }", double},
		{"twiceInElse", "if (flag) { assert(true); } else { assert(checkSig(sig, this.pk)); assert(checkSig(sig, this.pk)); }", double},
		{"oncePerArmInLoop2", "for (let i = 0n; i < 2n; i++) { if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); } }", double},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			source := `
import { SmartContract, assert, Sig, PubKey, checkSig } from 'runar-lang';

class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  public m(sig: Sig, flag: boolean) {
    ` + c.body + `
    assert(true);
  }
}
`
			res := TypeCheck(mustParseTS(t, source))
			if c.want == "" {
				if len(res.Errors) > 0 {
					t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
				}
				return
			}
			for _, e := range res.Errors {
				if strings.Contains(e.Message, c.want) {
					return
				}
			}
			t.Fatalf("expected %q, got: %v", c.want, res.ErrorStrings())
		})
	}
}

// TestTypeCheck_F0129_AffineLineage: an affine Sig reaching the consuming
// call through an array literal, a ByteString upcast alias, toByteString(..)
// or a ternary is still consumed, while distinct Sigs, one consumption per
// arm, a ternary of one Sig consumed once and an alias that is only read stay
// legal. Proves the type checker's verdict only; the seven-tier CLI matrix is
// conformance/runner/__tests__/f0129-affine-lineage.test.ts.
func TestTypeCheck_F0129_AffineLineage(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"arrayDup", "assert(checkMultiSig([sig, sig], [this.pk, this.pk2]));", "affine value 'sig' has already been consumed"},
		{"arrayThenSig", "assert(checkMultiSig([sig], [this.pk])); assert(checkSig(sig, this.pk2));", "affine value 'sig' has already been consumed"},
		{"arrayLocalDup", "const sigs = [sig, sig]; assert(checkMultiSig(sigs, [this.pk, this.pk2]));", "affine value 'sigs' has already been consumed"},
		{"upcastAliasTwice", "const b: ByteString = sig; assert(checkSig(b, this.pk)); assert(checkSig(b, this.pk2));", "affine value 'b' has already been consumed"},
		{"toByteStringThenSig", "assert(checkSig(toByteString(sig), this.pk)); assert(checkSig(sig, this.pk2));", "affine value 'sig' has already been consumed"},
		{"ternaryThenSig", "assert(checkSig(flag ? sig : sig, this.pk)); assert(checkSig(sig, this.pk2));", "affine value 'sig' has already been consumed"},
		{"ternaryLocal", "const s: Sig = flag ? sig : sig2; assert(checkSig(s, this.pk)); assert(checkSig(sig2, this.pk2));", "affine value 'sig2' has already been consumed"},
		{"arrayDistinct", "assert(checkMultiSig([sig, sig2], [this.pk, this.pk2]));", ""},
		{"arrayLocalDistinct", "const sigs = [sig, sig2]; assert(checkMultiSig(sigs, [this.pk, this.pk2]));", ""},
		{"arrayInOneArm", "if (flag) { assert(checkMultiSig([sig], [this.pk])); } else { assert(checkSig(sig, this.pk2)); }", ""},
		{"ternarySameOnce", "assert(checkSig(flag ? sig : sig, this.pk));", ""},
		{"upcastOnlyRead", "const b: ByteString = sig; assert(len(b) > 0n); assert(checkSig(sig, this.pk));", ""},
		{"ternaryOverAlias", "const b: Sig = sig; const t: Sig = flag ? b : sig2; assert(len(t) > 0n); assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2));", ""},
		{"siblingArmName", "if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } else { const b: ByteString = other; assert(checkSig(b, this.pk)); } assert(checkSig(sig, this.pk2));", ""},
		{"armAliasNotAfter", "if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } const b: ByteString = other; assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));", ""},
		{"outerAliasAfterInnerShadow", "const b: ByteString = sig; if (flag) { const b: ByteString = other; assert(len(b) > 0n); } assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));", "affine value 'sig' has already been consumed"},
		{"innerShadowAlias", "const b: ByteString = sig; if (flag) { const b: ByteString = sig2; assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2)); } assert(len(b) > 0n);", "affine value 'sig2' has already been consumed"},
		{"ternaryCrossedConservative", "assert(checkSig(flag ? sig : sig2, this.pk)); assert(checkSig(flag ? sig2 : sig, this.pk2));", "has already been consumed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			source := `
import { SmartContract, assert, Sig, PubKey, ByteString, checkSig, checkMultiSig, toByteString, len } from 'runar-lang';

class C extends SmartContract {
  readonly pk: PubKey;
  readonly pk2: PubKey;
  constructor(pk: PubKey, pk2: PubKey) { super(pk, pk2); this.pk = pk; this.pk2 = pk2; }
  public m(sig: Sig, sig2: Sig, flag: boolean, other: ByteString) {
    ` + c.body + `
    assert(true);
  }
}
`
			res := TypeCheck(mustParseTS(t, source))
			if c.want == "" {
				if len(res.Errors) > 0 {
					t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
				}
				return
			}
			for _, e := range res.Errors {
				if strings.Contains(e.Message, c.want) {
					return
				}
			}
			t.Fatalf("expected %q, got: %v", c.want, res.ErrorStrings())
		})
	}
}

// TestTypeCheck_N109_AffineConsumptionThroughHelpers: private helpers are
// inlined, so a call consumes the arguments at the parameter positions the
// helper consumes (directly, through an alias, or transitively through another
// helper). `this.h(sig)` twice, or once in a 2-iteration loop, must get the
// same diagnostic as a sequential double use; a single call, one call per
// if/else arm, and a helper that takes a Sig without consuming it stay legal.
// Proves the type checker's verdict only; a helper consuming a PROPERTY is not
// covered (the summary is over parameters).
func TestTypeCheck_N109_AffineConsumptionThroughHelpers(t *testing.T) {
	const h = "private h(s: Sig): void { assert(checkSig(s, this.pk)); }"
	const double = "affine value 'sig' has already been consumed"
	cases := []struct {
		name, helpers, params, body, want string
	}{
		{"twice", h, "sig: Sig", "this.h(sig); this.h(sig);", double},
		{"loop2", h, "sig: Sig", "for (let i = 0n; i < 2n; i++) { this.h(sig); }", double},
		{"directThenHelper", h, "sig: Sig", "assert(checkSig(sig, this.pk)); this.h(sig);", double},
		{"transitive", h + " private g(t: bigint, s2: Sig): void { assert(t > 0n); this.h(s2); }", "sig: Sig", "this.g(1n, sig); this.g(2n, sig);", double},
		{"aliasInHelper", "private h(s: Sig): void { const a: Sig = s; assert(checkSig(a, this.pk)); }", "sig: Sig", "this.h(sig); this.h(sig);", double},
		{"preimageTwice", "private p(x: SigHashPreimage): void { assert(checkPreimage(x)); }", "preimage: SigHashPreimage", "this.p(preimage); this.p(preimage);", "affine value 'preimage' has already been consumed"},
		{"once", h, "sig: Sig", "this.h(sig);", ""},
		{"oncePerArm", h, "sig: Sig, flag: boolean", "if (flag) { this.h(sig); } else { this.h(sig); }", ""},
		{"twoSigs", h, "sig1: Sig, sig2: Sig", "this.h(sig1); this.h(sig2);", ""},
		{"nonConsumingHelper", "private n(s: Sig): bigint { return len(s); }", "sig: Sig", "assert(this.n(sig) > 0n); assert(this.n(sig) > 0n); assert(checkSig(sig, this.pk));", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			source := `
import { SmartContract, assert, Sig, SigHashPreimage, PubKey, checkSig, checkPreimage, len } from 'runar-lang';

class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
  ` + c.helpers + `
  public m(` + c.params + `) {
    ` + c.body + `
    assert(true);
  }
}
`
			res := TypeCheck(mustParseTS(t, source))
			if c.want == "" {
				if len(res.Errors) > 0 {
					t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
				}
				return
			}
			for _, e := range res.Errors {
				if strings.Contains(e.Message, c.want) {
					return
				}
			}
			t.Fatalf("expected %q, got: %v", c.want, res.ErrorStrings())
		})
	}
}

// TestTypeCheck_N288_AffinePropertyConsumptionThroughHelpers: the N-109
// summary covered parameters only. A helper that consumes a PROPERTY
// (`checkSig(this.sig, ..)`, `checkPreimage(this.txPreimage)`) is inlined at
// every call site, so calling it twice must get the diagnostic a direct double
// use of the property gets, also per loop iteration, after a direct consume,
// through an alias and transitively; a single call, one call per if/else arm,
// and a helper that only reads the property stay legal. Proves the type
// checker's verdict only, not the emitted script.
func TestTypeCheck_N288_AffinePropertyConsumptionThroughHelpers(t *testing.T) {
	const h = "private h(): void { assert(checkSig(this.sig, this.pk)); }"
	const double = "affine value 'this.sig' has already been consumed"
	const stateless = `class C extends SmartContract {
  readonly pk: PubKey;
  readonly sig: Sig;
  constructor(pk: PubKey, sig: Sig) { super(pk, sig); this.pk = pk; this.sig = sig; }
`
	const stateful = `class C extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
`
	cases := []struct {
		name, header, helpers, params, body, want string
	}{
		{"twice", stateless, h, "", "this.h(); this.h();", double},
		{"loop2", stateless, h, "", "for (let i = 0n; i < 2n; i++) { this.h(); }", double},
		{"directThenHelper", stateless, h, "", "assert(checkSig(this.sig, this.pk)); this.h();", double},
		{"transitive", stateless, h + " private g(t: bigint): void { assert(t > 0n); this.h(); }", "", "this.g(1n); this.g(2n);", double},
		{"aliasInHelper", stateless, "private h(): void { const a: Sig = this.sig; assert(checkSig(a, this.pk)); }", "", "this.h(); this.h();", double},
		{"txPreimageTwice", stateful, "private h(): void { assert(checkPreimage(this.txPreimage)); }", "", "this.h(); this.h(); this.count = this.count + 1n;", "affine value 'this.txPreimage' has already been consumed"},
		{"once", stateless, h, "", "this.h();", ""},
		{"oncePerArm", stateless, h, "flag: boolean", "if (flag) { this.h(); } else { this.h(); }", ""},
		{"readOnlyHelper", stateless, "private n(): bigint { return len(this.sig); }", "", "assert(this.n() > 0n); assert(this.n() > 0n); assert(checkSig(this.sig, this.pk));", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			source := `
import { SmartContract, StatefulSmartContract, assert, Sig, PubKey, checkSig, checkPreimage, len } from 'runar-lang';

` + c.header + `  ` + c.helpers + `
  public m(` + c.params + `) {
    ` + c.body + `
    assert(true);
  }
}
`
			res := TypeCheck(mustParseTS(t, source))
			if c.want == "" {
				if len(res.Errors) > 0 {
					t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
				}
				return
			}
			for _, e := range res.Errors {
				if strings.Contains(e.Message, c.want) {
					return
				}
			}
			t.Fatalf("expected %q, got: %v", c.want, res.ErrorStrings())
		})
	}
}

// ---------------------------------------------------------------------------
// F-265: substr() literal negative start is a compile-time error
//
// substr(witness, start, len) lowers to a raw OP_SPLIT argument. No pass
// enforced start >= 0: a literal negative start (`substr(a, -5n, 3n)`)
// type-checked as plain 'bigint' (the standard subtype loop never inspects a
// literal's VALUE) and compiled to a script that aborts at runtime -- `-5n`
// minimal-encodes to `<85>`, which OP_SPLIT rejects as out of range.
//
// Proves: a literal (bare or unary-negated BigIntLiteral) negative start is
// now a typecheck-time diagnostic, mirroring the existing
// extractPrevOutputScript/requireOutputP2PKH "must be >= 0" literal-bound
// pattern above. Does not prove: anything about a NON-literal negative start
// (a variable or computed expression) -- that remains a runtime abort,
// unchanged, because the stack model has no static value range for a
// non-literal.
// ---------------------------------------------------------------------------

func TestTypeCheck_F265_SubstrLiteralNegativeStartRejected(t *testing.T) {
	source := `
import { SmartContract, assert, ByteString, substr } from 'runar-lang';

class C extends SmartContract {
  readonly a: ByteString;
  constructor(a: ByteString) { super(a); this.a = a; }
  public unlock(): void {
    assert(substr(this.a, -5n, 3n) === this.a);
  }
}
`
	res := TypeCheck(mustParseTS(t, source))
	for _, e := range res.Errors {
		if strings.Contains(e.Message, "substr() argument 2 (start) must be >= 0; got -5") {
			return
		}
	}
	t.Fatalf("expected a substr() start-bound error, got: %v", res.ErrorStrings())
}

func TestTypeCheck_F265_SubstrLiteralNonNegativeStartAccepted(t *testing.T) {
	source := `
import { SmartContract, assert, ByteString, substr } from 'runar-lang';

class C extends SmartContract {
  readonly a: ByteString;
  constructor(a: ByteString) { super(a); this.a = a; }
  public unlock(): void {
    assert(substr(this.a, 0n, 3n) === this.a);
  }
}
`
	res := TypeCheck(mustParseTS(t, source))
	if len(res.Errors) > 0 {
		t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
	}
}

func TestTypeCheck_F265_SubstrNonLiteralStartUnchanged(t *testing.T) {
	source := `
import { SmartContract, assert, ByteString, substr } from 'runar-lang';

class C extends SmartContract {
  readonly a: ByteString;
  constructor(a: ByteString) { super(a); this.a = a; }
  public unlock(n: bigint): void {
    assert(substr(this.a, n, 3n) === this.a);
  }
}
`
	res := TypeCheck(mustParseTS(t, source))
	if len(res.Errors) > 0 {
		t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
	}
}

// ---------------------------------------------------------------------------
// N-234: a property initializer of the wrong literal family compiled
// without complaint. Proves only the Go tier's checkPropertyInitializers;
// the 7-tier cross-compiler shape is conformance/negatives/N233-*.
// ---------------------------------------------------------------------------

func TestTypeCheck_N234_RejectsByteStringInitializerForBigintProperty(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class BadScalarInit extends SmartContract {
  readonly x: bigint = 'ab';
  constructor() { super(); }
  public check(): void { assert(this.x === 1n); }
}
`
	res := TypeCheck(mustParseTS(t, source))
	if len(res.Errors) == 0 {
		t.Fatalf("expected a type error for a ByteString literal initializing a bigint property, got none")
	}
	joined := strings.Join(res.ErrorStrings(), "; ")
	if !strings.Contains(joined, "type 'ByteString' is not assignable to type 'bigint'") {
		t.Fatalf("expected the not-assignable diagnostic, got: %s", joined)
	}
}

func TestTypeCheck_N234_RejectsToByteStringCallInitializerForBigintProperty(t *testing.T) {
	source := `
import { SmartContract, assert, toByteString } from 'runar-lang';

class BadScalarInit extends SmartContract {
  readonly x: bigint = toByteString('ab');
  constructor() { super(); }
  public check(): void { assert(this.x === 1n); }
}
`
	res := TypeCheck(mustParseTS(t, source))
	if len(res.Errors) == 0 {
		t.Fatalf("expected a type error for a toByteString(...) literal initializing a bigint property, got none")
	}
	joined := strings.Join(res.ErrorStrings(), "; ")
	if !strings.Contains(joined, "type 'ByteString' is not assignable to type 'bigint'") {
		t.Fatalf("expected the not-assignable diagnostic, got: %s", joined)
	}
}

func TestTypeCheck_N234_StillAcceptsWellTypedScalarInitializer(t *testing.T) {
	source := `
import { SmartContract, assert } from 'runar-lang';

class GoodScalarInit extends SmartContract {
  readonly x: bigint = 1n;
  constructor() { super(); }
  public check(): void { assert(this.x === 1n); }
}
`
	res := TypeCheck(mustParseTS(t, source))
	if len(res.Errors) > 0 {
		t.Fatalf("expected no type errors, got: %v", res.ErrorStrings())
	}
}
