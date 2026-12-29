package frontend

import (
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Test: Ruby parser produces valid AST structure (inline contracts)
// ---------------------------------------------------------------------------

func TestParseRuby_P2PKH(t *testing.T) {
	source := []byte(`require 'runar'

class P2PKH < Runar::SmartContract
  prop :pub_key_hash, Addr

  def initialize(pub_key_hash)
    super(pub_key_hash)
    @pub_key_hash = pub_key_hash
  end

  runar_public sig: Sig, pub_key: PubKey
  def unlock(sig, pub_key)
    assert hash160(pub_key) == @pub_key_hash
    assert check_sig(sig, pub_key)
  end
end
`)
	result := ParseSource(source, "P2PKH.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if result.Contract.Name != "P2PKH" {
		t.Errorf("expected P2PKH, got %s", result.Contract.Name)
	}
	if result.Contract.ParentClass != "SmartContract" {
		t.Errorf("expected SmartContract, got %s", result.Contract.ParentClass)
	}
	// Should have 1 property: pubKeyHash (snake_case -> camelCase)
	if len(result.Contract.Properties) != 1 {
		t.Fatalf("expected 1 property, got %d", len(result.Contract.Properties))
	}
	prop := result.Contract.Properties[0]
	if prop.Name != "pubKeyHash" {
		t.Errorf("expected property name 'pubKeyHash', got %s", prop.Name)
	}
	if !prop.Readonly {
		t.Errorf("expected pubKeyHash to be readonly (stateless contract)")
	}

	// Should have 1 method: unlock
	if len(result.Contract.Methods) != 1 {
		t.Fatalf("expected 1 method, got %d", len(result.Contract.Methods))
	}
	method := result.Contract.Methods[0]
	if method.Name != "unlock" {
		t.Errorf("expected method name 'unlock', got %s", method.Name)
	}
	if method.Visibility != "public" {
		t.Errorf("expected unlock to be public, got %s", method.Visibility)
	}
	if len(method.Params) != 2 {
		t.Fatalf("expected 2 params, got %d", len(method.Params))
	}
	if method.Params[0].Name != "sig" {
		t.Errorf("expected param 'sig', got %s", method.Params[0].Name)
	}
	if method.Params[1].Name != "pubKey" {
		t.Errorf("expected param 'pubKey', got %s", method.Params[1].Name)
	}
}

func TestParseRuby_StatefulCounter(t *testing.T) {
	source := []byte(`require 'runar'

class Counter < Runar::StatefulSmartContract
  prop :count, Bigint

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def increment
    @count += 1
  end

  runar_public
  def decrement
    assert @count > 0
    @count -= 1
  end
end
`)
	result := ParseSource(source, "Counter.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if result.Contract.Name != "Counter" {
		t.Errorf("expected Counter, got %s", result.Contract.Name)
	}
	if result.Contract.ParentClass != "StatefulSmartContract" {
		t.Errorf("expected StatefulSmartContract, got %s", result.Contract.ParentClass)
	}
	// Stateful: property should NOT be readonly by default
	if len(result.Contract.Properties) != 1 {
		t.Fatalf("expected 1 property, got %d", len(result.Contract.Properties))
	}
	if result.Contract.Properties[0].Readonly {
		t.Errorf("expected count to be mutable in stateful contract")
	}
	// Should have 2 methods: increment, decrement
	if len(result.Contract.Methods) != 2 {
		t.Fatalf("expected 2 methods, got %d", len(result.Contract.Methods))
	}
	if result.Contract.Methods[0].Name != "increment" {
		t.Errorf("expected method name 'increment', got %s", result.Contract.Methods[0].Name)
	}
	if result.Contract.Methods[0].Visibility != "public" {
		t.Errorf("expected increment to be public, got %s", result.Contract.Methods[0].Visibility)
	}
	if result.Contract.Methods[1].Name != "decrement" {
		t.Errorf("expected method name 'decrement', got %s", result.Contract.Methods[1].Name)
	}
}

func TestParseRuby_Arithmetic(t *testing.T) {
	source := []byte(`require 'runar'

class Arithmetic < Runar::SmartContract
  prop :target, Bigint

  def initialize(target)
    super(target)
    @target = target
  end

  runar_public a: Bigint, b: Bigint
  def verify(a, b)
    sum_val = a + b
    diff = a - b
    prod = a * b
    quot = a / b
    result = sum_val + diff + prod + quot
    assert result == @target
  end
end
`)
	result := ParseSource(source, "Arithmetic.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if result.Contract.Name != "Arithmetic" {
		t.Errorf("expected Arithmetic, got %s", result.Contract.Name)
	}
	// Property: target, readonly (stateless)
	if len(result.Contract.Properties) != 1 {
		t.Fatalf("expected 1 property, got %d", len(result.Contract.Properties))
	}
	if result.Contract.Properties[0].Name != "target" {
		t.Errorf("expected property 'target', got %s", result.Contract.Properties[0].Name)
	}
	if !result.Contract.Properties[0].Readonly {
		t.Errorf("expected 'target' to be readonly")
	}
	// Method: verify with 2 params
	if len(result.Contract.Methods) != 1 {
		t.Fatalf("expected 1 method, got %d", len(result.Contract.Methods))
	}
	if result.Contract.Methods[0].Name != "verify" {
		t.Errorf("expected method 'verify', got %s", result.Contract.Methods[0].Name)
	}
	if len(result.Contract.Methods[0].Params) != 2 {
		t.Fatalf("expected 2 params, got %d", len(result.Contract.Methods[0].Params))
	}
	if result.Contract.Methods[0].Params[0].Name != "a" {
		t.Errorf("expected param 'a', got %s", result.Contract.Methods[0].Params[0].Name)
	}
	if result.Contract.Methods[0].Params[1].Name != "b" {
		t.Errorf("expected param 'b', got %s", result.Contract.Methods[0].Params[1].Name)
	}
}

func TestParseRuby_SnakeToCamelConversion(t *testing.T) {
	source := []byte(`require 'runar'

class Escrow < Runar::SmartContract
  prop :buyer_pub_key, PubKey
  prop :seller_pub_key, PubKey

  def initialize(buyer_pub_key, seller_pub_key)
    super(buyer_pub_key, seller_pub_key)
    @buyer_pub_key = buyer_pub_key
    @seller_pub_key = seller_pub_key
  end

  runar_public sig: Sig
  def release_by_seller(sig)
    assert check_sig(sig, @seller_pub_key)
  end
end
`)
	result := ParseSource(source, "Escrow.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	// Properties should be camelCase
	if len(result.Contract.Properties) != 2 {
		t.Fatalf("expected 2 properties, got %d", len(result.Contract.Properties))
	}
	if result.Contract.Properties[0].Name != "buyerPubKey" {
		t.Errorf("expected 'buyerPubKey', got %s", result.Contract.Properties[0].Name)
	}
	if result.Contract.Properties[1].Name != "sellerPubKey" {
		t.Errorf("expected 'sellerPubKey', got %s", result.Contract.Properties[1].Name)
	}
	// Method name should be camelCase
	if len(result.Contract.Methods) != 1 {
		t.Fatalf("expected 1 method, got %d", len(result.Contract.Methods))
	}
	if result.Contract.Methods[0].Name != "releaseBySeller" {
		t.Errorf("expected 'releaseBySeller', got %s", result.Contract.Methods[0].Name)
	}
}

func TestParseRuby_IfElsifElse(t *testing.T) {
	source := []byte(`require 'runar'

class BranchTest < Runar::SmartContract
  prop :value, Bigint

  runar_public x: Bigint
  def check(x)
    if x > 10
      assert true
    elsif x > 5
      assert true
    else
      assert false
    end
  end
end
`)
	result := ParseSource(source, "BranchTest.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if result.Contract.Name != "BranchTest" {
		t.Errorf("expected BranchTest, got %s", result.Contract.Name)
	}
	// Should parse the method body without errors
	if len(result.Contract.Methods) != 1 {
		t.Fatalf("expected 1 method, got %d", len(result.Contract.Methods))
	}
	if len(result.Contract.Methods[0].Body) == 0 {
		t.Error("expected non-empty method body")
	}
}

func TestParseRuby_ForLoop(t *testing.T) {
	source := []byte(`require 'runar'

class LoopTest < Runar::SmartContract
  prop :value, Bigint

  runar_public n: Bigint
  def compute(n)
    total = 0
    for i in 0...n do
      total += i
    end
    assert total == @value
  end
end
`)
	result := ParseSource(source, "LoopTest.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	// Check that the method has a for loop statement
	if len(result.Contract.Methods) != 1 {
		t.Fatalf("expected 1 method, got %d", len(result.Contract.Methods))
	}
	if len(result.Contract.Methods[0].Body) < 2 {
		t.Fatal("expected at least 2 statements in method body (variable decl + for loop)")
	}
	// F-0368: pin the lowering. `0...n` is EXCLUSIVE, so the loop condition is
	// `i < n` (a `<=` would run one extra iteration), and the parse is clean.
	if len(result.Errors) != 0 {
		t.Fatalf("expected no parse errors, got %v", result.Errors)
	}
	f, ok := result.Contract.Methods[0].Body[1].(ForStmt)
	if !ok {
		t.Fatalf("Body[1] is %T, want ForStmt", result.Contract.Methods[0].Body[1])
	}
	assertRubyForBound(t, f, "i", "<", "n")
}

// F-0368: `for j in 0..3` is INCLUSIVE, so the condition is `j <= 3`, one more
// iteration than `0...3`. The two spellings must not be confused.
func TestParseRuby_ForLoop_InclusiveRange(t *testing.T) {
	source := []byte(`require 'runar'

class LoopTest < Runar::SmartContract
  prop :value, Bigint

  runar_public n: Bigint
  def compute(n)
    total = 0
    for j in 0..3 do
      total += j
    end
    assert total == @value
  end
end
`)
	result := ParseSource(source, "LoopTest.runar.rb")
	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if len(result.Errors) != 0 {
		t.Fatalf("expected no parse errors, got %v", result.Errors)
	}
	f, ok := result.Contract.Methods[0].Body[1].(ForStmt)
	if !ok {
		t.Fatalf("Body[1] is %T, want ForStmt", result.Contract.Methods[0].Body[1])
	}
	assertRubyForBound(t, f, "j", "<=", "3")
}

// assertRubyForBound checks `for <v> ...` lowered to a counting loop from the
// declared start, with condition `<v> <op> <bound>` where bound is either an
// identifier name or an integer literal.
func assertRubyForBound(t *testing.T, f ForStmt, v, op, bound string) {
	t.Helper()
	if f.Init.Name != v {
		t.Errorf("loop variable = %q, want %q", f.Init.Name, v)
	}
	cond, ok := f.Condition.(BinaryExpr)
	if !ok {
		t.Fatalf("loop condition is %T, want BinaryExpr", f.Condition)
	}
	if cond.Op != op {
		t.Errorf("loop condition operator = %q, want %q", cond.Op, op)
	}
	if left, ok := cond.Left.(Identifier); !ok || left.Name != v {
		t.Errorf("loop condition left = %#v, want identifier %q", cond.Left, v)
	}
	switch r := cond.Right.(type) {
	case Identifier:
		if r.Name != bound {
			t.Errorf("loop bound = %q, want %q", r.Name, bound)
		}
	case BigIntLiteral:
		if r.Value.String() != bound {
			t.Errorf("loop bound = %s, want %s", r.Value, bound)
		}
	default:
		t.Errorf("loop bound is %T, want identifier or integer literal", cond.Right)
	}
}

func TestParseRuby_ReadonlyProp(t *testing.T) {
	source := []byte(`require 'runar'

class Token < Runar::StatefulSmartContract
  prop :owner, PubKey
  prop :balance, Bigint
  prop :token_id, ByteString, readonly: true

  runar_public sig: Sig
  def transfer(sig)
    assert check_sig(sig, @owner)
  end
end
`)
	result := ParseSource(source, "Token.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if len(result.Contract.Properties) != 3 {
		t.Fatalf("expected 3 properties, got %d", len(result.Contract.Properties))
	}
	// owner and balance should be mutable; tokenId should be readonly
	if result.Contract.Properties[0].Readonly {
		t.Errorf("expected 'owner' to be mutable")
	}
	if result.Contract.Properties[1].Readonly {
		t.Errorf("expected 'balance' to be mutable")
	}
	if !result.Contract.Properties[2].Readonly {
		t.Errorf("expected 'tokenId' to be readonly")
	}
	if result.Contract.Properties[2].Name != "tokenId" {
		t.Errorf("expected 'tokenId', got %s", result.Contract.Properties[2].Name)
	}
}

// F-206: 'Bool' must alias to boolean exactly like 'Boolean' does. The
// native Ruby tier's own reference parser (parser_ruby.rb) already maps
// both spellings; this tier's rbMapType only had 'Boolean'.
func TestParseRuby_BoolTypeAlias(t *testing.T) {
	source := []byte(`require 'runar'

class Flag < Runar::SmartContract
  prop :flag, Bool

  runar_public
  def check
    assert @flag
  end
end
`)
	result := ParseSource(source, "Flag.runar.rb")
	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if len(result.Contract.Properties) != 1 {
		t.Fatalf("expected 1 property, got %d", len(result.Contract.Properties))
	}
	prim, ok := result.Contract.Properties[0].Type.(PrimitiveType)
	if !ok || prim.Name != "boolean" {
		t.Fatalf("expected 'Bool' to map to PrimitiveType{boolean}, got %#v (errors: %v)",
			result.Contract.Properties[0].Type, result.Errors)
	}
}

func TestParseRuby_AutoGeneratedConstructor(t *testing.T) {
	source := []byte(`require 'runar'

class Simple < Runar::SmartContract
  prop :value, Bigint

  runar_public x: Bigint
  def check(x)
    assert x == @value
  end
end
`)
	result := ParseSource(source, "Simple.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	// Constructor should be auto-generated
	ctor := result.Contract.Constructor
	if ctor.Name != "constructor" {
		t.Errorf("expected constructor name 'constructor', got %s", ctor.Name)
	}
	if len(ctor.Params) != 1 {
		t.Fatalf("expected 1 constructor param, got %d", len(ctor.Params))
	}
	if ctor.Params[0].Name != "value" {
		t.Errorf("expected constructor param 'value', got %s", ctor.Params[0].Name)
	}
	// Should have super() call + assignment = 2 statements
	if len(ctor.Body) != 2 {
		t.Errorf("expected 2 constructor body statements, got %d", len(ctor.Body))
	}
}

func TestParseRuby_UnlessStatement(t *testing.T) {
	source := []byte(`require 'runar'

class UnlessTest < Runar::SmartContract
  prop :value, Bigint

  runar_public x: Bigint
  def check(x)
    unless x == 0
      assert x > 0
    end
  end
end
`)
	result := ParseSource(source, "UnlessTest.runar.rb")

	if result.Contract == nil {
		t.Fatalf("expected contract, got nil (errors: %v)", result.Errors)
	}
	if len(result.Contract.Methods) != 1 {
		t.Fatalf("expected 1 method, got %d", len(result.Contract.Methods))
	}
	if len(result.Contract.Methods[0].Body) == 0 {
		t.Error("expected non-empty method body for unless statement")
	}
	// F-0368: `unless c` is `if !c`. Dropping the negation would run the body
	// exactly when it must not, and a non-empty body cannot tell.
	if len(result.Errors) != 0 {
		t.Fatalf("expected no parse errors, got %v", result.Errors)
	}
	ifs, ok := result.Contract.Methods[0].Body[0].(IfStmt)
	if !ok {
		t.Fatalf("Body[0] is %T, want IfStmt", result.Contract.Methods[0].Body[0])
	}
	neg, ok := ifs.Condition.(UnaryExpr)
	if !ok || neg.Op != "!" {
		t.Fatalf("unless condition = %#v, want UnaryExpr{Op: \"!\"}", ifs.Condition)
	}
	cmp, ok := neg.Operand.(BinaryExpr)
	if !ok || cmp.Op != "===" {
		t.Fatalf("negated operand = %#v, want BinaryExpr{Op: \"===\"}", neg.Operand)
	}
	if len(ifs.Then) != 1 {
		t.Errorf("unless body has %d statements, want 1", len(ifs.Then))
	}
	if len(ifs.Else) != 0 {
		t.Errorf("unless has %d else statements, want none", len(ifs.Else))
	}
}

func TestRubyParser_UnknownParentClass(t *testing.T) {
	source := `
class Foo < Runar::UnknownBase
  prop :x, Bigint
  def initialize(x)
    super(x)
  end
  runar_public
  def bar
    assert @x > 0
  end
end
`
	result := ParseSource([]byte(source), "Test.runar.rb")
	if result.Contract != nil && len(result.Errors) == 0 {
		t.Error("expected errors or nil contract for unknown parent class, got neither")
	}
}

func TestRubyParser_MissingPropType(t *testing.T) {
	source := `
class Foo < Runar::SmartContract
  prop :x
  def initialize(x)
    super(x)
  end
  runar_public
  def bar
    assert @x > 0
  end
end
`
	result := ParseSource([]byte(source), "Test.runar.rb")
	if result.Contract != nil && len(result.Errors) == 0 {
		t.Error("expected errors or nil contract for prop missing type, got neither")
	}
}

func TestRubyParser_MissingMethodEnd(t *testing.T) {
	source := `
class Foo < Runar::SmartContract
  prop :x, Bigint
  def initialize(x)
    super(x)
  end
  runar_public
  def bar
    assert @x > 0
`
	result := ParseSource([]byte(source), "Test.runar.rb")
	if result.Contract != nil && len(result.Errors) == 0 {
		t.Error("expected errors or nil contract for unclosed method, got neither")
	}
}

func TestRubyParser_EmptySource(t *testing.T) {
	result := ParseSource([]byte(""), "Test.runar.rb")
	if result.Contract != nil && len(result.Errors) == 0 {
		t.Error("expected errors or nil contract for empty source, got neither")
	}
}

// F-0133: Ruby binds `!` tighter than `==` (`!a == b` is `(!a) == b`), only the
// keyword `not` sits below `==`, and `x!=y` lexes as `x != y`. The parser used
// to read `!a == b` as `!(a == b)` and lex `x!=y` as `x!` `=` `y`. Cross-tier
// bytes are checked in conformance/runner/__tests__/f0133-ruby-bang-precedence.test.ts.
func f0133AssertArg(t *testing.T, body string) Expression {
	t.Helper()
	source := []byte(`class Bang < Runar::SmartContract
  prop :k, Bigint
  def initialize(k)
    super(k)
    @k = k
  end
  runar_public a: Boolean, b: Boolean, x: Bigint, y: Bigint
  def check(a, b, x, y)
` + body + `
  end
end
`)
	result := ParseSource(source, "Bang.runar.rb")
	if len(result.Errors) > 0 || result.Contract == nil {
		t.Fatalf("parse errors for %q: %v", body, result.Errors)
	}
	for _, m := range result.Contract.Methods {
		if m.Name == "check" {
			call := m.Body[0].(ExpressionStmt).Expr.(CallExpr)
			return call.Args[0]
		}
	}
	t.Fatalf("no check method")
	return nil
}

func TestParseRuby_BangBindsTighterThanEq_F0133(t *testing.T) {
	e, ok := f0133AssertArg(t, "    assert !a == b").(BinaryExpr)
	if !ok || e.Op != "===" {
		t.Fatalf("`!a == b`: want BinaryExpr ===, got %#v", f0133AssertArg(t, "    assert !a == b"))
	}
	left, ok := e.Left.(UnaryExpr)
	if !ok || left.Op != "!" || left.Operand.(Identifier).Name != "a" {
		t.Fatalf("`!a == b`: want left (!a), got %#v", e.Left)
	}
	if e.Right.(Identifier).Name != "b" {
		t.Fatalf("`!a == b`: want right b, got %#v", e.Right)
	}
}

func TestParseRuby_TightNotEqualLexes_F0133(t *testing.T) {
	e, ok := f0133AssertArg(t, "    assert x!=y").(BinaryExpr)
	if !ok || e.Op != "!==" || e.Left.(Identifier).Name != "x" || e.Right.(Identifier).Name != "y" {
		t.Fatalf("`x!=y`: want x !== y, got %#v", e)
	}
}

func TestParseRuby_NotKeywordStaysLow_F0133(t *testing.T) {
	e, ok := f0133AssertArg(t, "    assert not a == b").(UnaryExpr)
	if !ok || e.Op != "!" {
		t.Fatalf("`not a == b`: want UnaryExpr !, got %#v", e)
	}
	if inner, ok := e.Operand.(BinaryExpr); !ok || inner.Op != "===" {
		t.Fatalf("`not a == b`: want !(a === b), got %#v", e.Operand)
	}
}

// F-0186: in Ruby, `assert(x) || y` asserts only x. A token after the
// argument of an assert statement is refused at that token, never folded
// into the condition or parsed as a new statement (`assert(x) - c` used to
// compile here as assert(x) plus a discarded `-c`, and a modifier `if` as a
// block `if`). Cross-tier gate: conformance/negatives/f0186-*.test.ts.
func f0186Src(body string) string {
	return "require 'runar'\n\nclass AParOr < Runar::SmartContract\n  prop :k, Bigint\n\n" +
		"  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n" +
		"  runar_public a: Bigint, b: Boolean, c: Bigint\n  def unlock(a, b, c)\n    " + body + "\n  end\nend\n"
}

func TestF0186_RubyAssertTrailingTokenRefused(t *testing.T) {
	for body, tok := range map[string]string{
		"assert(a == @k) || b": "||",
		"assert(a == @k) - c":  "-",
		"assert(a == @k) if b": "if",
		"assert a == @k if b":  "if",
	} {
		res := ParseRuby([]byte(f0186Src(body)), "AParOr.runar.rb")
		if len(res.Errors) == 0 {
			t.Errorf("%s: parsed with no errors", body)
			continue
		}
		e := res.Errors[0]
		want := "Unsupported statement starting with '" + tok + "'"
		col := strings.Index(body, " "+tok+" ") + 1 + 4
		if e.Message != want || e.Loc == nil || e.Loc.Line != 13 || e.Loc.Column != col {
			t.Errorf("%s: first error %q at %+v, want %q at 13:%d", body, e.Message, e.Loc, want, col)
		}
	}
	for _, body := range []string{"assert(a == @k)", "assert a == @k || b", "assert(a == @k) # || b"} {
		if res := ParseRuby([]byte(f0186Src(body)), "AParOr.runar.rb"); len(res.Errors) != 0 {
			t.Errorf("%s: unexpected errors %v", body, res.Errors)
		}
	}
}

// X-0029: Ruby binds `or` / `and` looser than a command call, so
// `assert a == @k or b` natively asserts only `a == @k`. A keyword `or` /
// `and` at depth 0 of a command-form assert argument is refused at the
// keyword (it compiled as assert((a == k) || b), weaker than native).
// Inside parentheses it keeps its
// whole-expression meaning. Cross-tier gate:
// conformance/negatives/x0029-rb-assert-keyword-or-and-parity.test.ts.
func TestX0029_RubyAssertKeywordOrAndRefused(t *testing.T) {
	for _, c := range []struct {
		body string
		col  int
		tok  string
	}{
		{"assert a == @k or b", 19, "or"},
		{"assert a == @k and b", 19, "and"},
		{"assert (a == @k) or b", 21, "or"},
		{"assert b or a == @k", 13, "or"},
		{"assert a == @k || b or b", 24, "or"},
		{"assert(a == @k or b)", 19, "or"},
	} {
		res := ParseRuby([]byte(f0186Src(c.body)), "AParOr.runar.rb")
		if len(res.Errors) == 0 {
			t.Errorf("%s: parsed with no errors", c.body)
			continue
		}
		e := res.Errors[0]
		want := "Unsupported statement starting with '" + c.tok + "'"
		if e.Message != want || e.Loc == nil || e.Loc.Line != 13 || e.Loc.Column != c.col {
			t.Errorf("%s: first error %q at %+v, want %q at 13:%d", c.body, e.Message, e.Loc, want, c.col)
		}
	}
	for _, body := range []string{"assert (a == @k or b)", "assert a == @k || (b and b)"} {
		if res := ParseRuby([]byte(f0186Src(body)), "AParOr.runar.rb"); len(res.Errors) != 0 {
			t.Errorf("%s: unexpected errors %v", body, res.Errors)
		}
	}
}

// X-0030: Ruby gives `or` / `and` equal precedence below `=`, `?:`, `||` and
// `&&`, and gives `not` an operand that runs up to the next `or` / `and`.
// Where this parser's reading (`||` / `&&` / `!` at their own levels) can
// differ, the keyword is refused at the stated token: `x = a == @k or b` is
// `(x = a == @k) or b`, `b or d and e` is `(b or d) and e`, `b or d ? e : b`
// is `b or (d ? e : b)`, `not b || d` is `not (b || d)`. Shapes that mean the
// same either way keep parsing. Cross-tier gate:
// conformance/negatives/x0030-rb-keyword-precedence-parity.test.ts.
func x0030Src(body string) string {
	return "require 'runar'\n\nclass KwMix < Runar::SmartContract\n  prop :k, Bigint\n\n" +
		"  def initialize(k)\n    super(k)\n    @k = k\n  end\n\n" +
		"  runar_public a: Bigint, b: Boolean, d: Boolean, e: Boolean\n" +
		"  def unlock(a, b, d, e)\n    " + body + "\n  end\nend\n"
}

func TestX0030_RubyKeywordPrecedenceRefused(t *testing.T) {
	for _, c := range []struct {
		body string
		col  int
		tok  string
	}{
		{"x = a == @k or b", 16, "or"},
		{"assert (b or d and e)", 19, "and"},
		{"assert (b || d and e)", 19, "and"},
		{"assert (b or d ? e : b)", 14, "or"},
		{"assert not b || d", 11, "not"},
		{"assert b || not d", 16, "not"},
		{"assert b == d == e", 18, "=="},
		{"assert not(b) == d", 11, "not"},
		{"assert b || not(b) == d", 16, "not"},
		{"assert (not b ? d : e)", 12, "not"},
		{"x = not b || d", 8, "not"},
		// F-0217: a statement that does not end at its line break, or that starts with a Ruby keyword.
		{"x = 1 if b", 10, "if"},
		{"x = 1 unless b", 10, "unless"},
		{"@k = a if b", 11, "if"},
		{"x = a assert b", 10, "assert"},
		{"begin", 4, "begin"},
	} {
		res := ParseRuby([]byte(x0030Src(c.body)), "KwMix.runar.rb")
		if len(res.Errors) != 1 {
			t.Errorf("%s: want exactly one error, got %v", c.body, res.Errors)
			continue
		}
		e := res.Errors[0]
		want := "Unsupported statement starting with '" + c.tok + "'"
		if e.Message != want || e.Loc == nil || e.Loc.Line != 13 || e.Loc.Column != c.col {
			t.Errorf("%s: error %q at %+v, want %q at 13:%d", c.body, e.Message, e.Loc, want, c.col)
		}
	}
	for _, body := range []string{
		"if b and d or e\n      assert e\n    end",
		"assert (not b == d)",
		"assert (not b or d)",
		"x = (b or d)",
		"assert not b",
		"assert not (b) == d",
		"x = (not(b)) == d",
		"if b\n      assert e else assert d end",
	} {
		if res := ParseRuby([]byte(x0030Src(body)), "KwMix.runar.rb"); len(res.Errors) != 0 {
			t.Errorf("%s: unexpected errors %v", body, res.Errors)
		}
	}
}
