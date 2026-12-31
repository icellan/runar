package scriptoperators

import runar "github.com/icellan/runar/packages/runar-go"

// Ops holds one native operator per method. It is Go code for the tests in this
// directory, not a contract the Rúnar compiler accepts.
type Ops struct {
	runar.StatefulSmartContract
	Count runar.Bigint
	Cells [2]runar.Bigint
}

// Eval runs a postfix program from the shared table with native operators and
// returns the stack.
func (c *Ops) Eval(rpn []string, integer func(string) (runar.Bigint, bool)) []runar.Bigint {
	var s []runar.Bigint
	for _, t := range rpn {
		if n, ok := integer(t); ok {
			s = append(s, n)
			continue
		}
		top := len(s) - 1
		b := s[top]
		switch {
		case t == "neg":
			s[top] = -b
			continue
		case t == "not":
			s[top] = ^b
			continue
		case t == "abs":
			s[top] = runar.Abs(b)
			continue
		}
		a := s[top-1]
		s = s[:top]
		switch {
		case t == "add":
			a = a + b
		case t == "sub":
			a = a - b
		case t == "mul":
			a = a * b
		case t == "div":
			a = a / b
		case t == "mod":
			a = a % b
		case t == "shl":
			a = a << b
		case t == "shr":
			a = a >> b
		case t == "and":
			a = a & b
		case t == "or":
			a = a | b
		case t == "xor":
			a = a ^ b
		case t == "eq":
			a = truth(a == b)
		case t == "ne":
			a = truth(a != b)
		case t == "lt":
			a = truth(a < b)
		case t == "le":
			a = truth(a <= b)
		case t == "gt":
			a = truth(a > b)
		case t == "ge":
			a = truth(a >= b)
		case t == "safediv":
			a = runar.Safediv(a, b)
		case t == "safemod":
			a = runar.Safemod(a, b)
		case t == "divmod":
			a = runar.Divmod(a, b)
		default:
			panic("unmapped operator " + t)
		}
		s[top-1] = a
	}
	return s
}

func truth(b bool) runar.Bigint {
	if b {
		return 1
	}
	return 0
}

// Num2Bin takes both operands from the stack. Its value receiver makes it a helper,
// which may be passed raw items.
func (c Ops) Num2Bin(value, size runar.Bigint) runar.ByteString { return runar.Num2Bin(value, size) }

// Pack takes its operand from the stack, like Num2Bin.
func (c Ops) Pack(value runar.Bigint) runar.ByteString { return runar.Pack(value) }

// OrHelper has a value receiver and takes a raw item from its caller.
func (c Ops) OrHelper(a runar.Bigint) runar.Bigint { return a | 256 }

func (c *Ops) ViaHelper() runar.Bigint { return c.OrHelper(c.Count << 8 >> 8) }
func (c *Ops) EmitCells()              { c.Cells[0] >>= 1; c.AddOutput(1, c.Cells) }

// Num2BinOf writes `a >> n` at 8 bytes: OP_NUM2BIN takes a non-minimal number.
func (c Ops) Num2BinOf(a, n runar.Bigint) runar.ByteString { return runar.Num2Bin(a>>n, 8) }

// PlusZero reads v as a number.
func (c *Ops) PlusZero(v func() runar.Bigint) runar.Bigint { return v() + 0 }

func (c *Ops) Literals() runar.Bigint                        { return 5 & 256 }
func (c *Ops) NotLiteral() runar.Bigint                      { return ^5 }
func (c *Ops) DivLiterals() runar.Bigint                     { return (-7) / 2 }
func (c *Ops) Precedence() runar.Bigint                      { return 1 + 2*3 - 4/2 }
func (c *Ops) Concat(a, b runar.ByteString) runar.ByteString { return a + b + "\x01" }

// Assigned uses every assignment form.
func (c *Ops) Assigned(a, n runar.Bigint) runar.Bigint {
	a <<= n
	a >>= n
	a >>= n
	a |= 256
	for i := 0; i < 2; i++ {
		a += 1
	}
	a--
	return a
}

func (c *Ops) Halve()                 { c.Count >>= 1 }
func (c *Ops) Restore()               { c.Count = c.Count | 5 }
func (c *Ops) OrZero()                { c.Count = c.Count | 0 }
func (c *Ops) Both()                  { c.Count = (c.Count >> 1) | 5 }
func (c *Ops) Outer()                 { c.Halve(); c.Count = c.Count | 5 }
func (c *Ops) HalveCell()             { c.Cells[0] >>= 1 }
func (c *Ops) Emit()                  { c.AddOutput(c.Count>>1, c.Count>>1) }
func (c *Ops) Double()                { c.Count *= 2 }
func (c *Ops) Average(b runar.Bigint) { c.Count = (c.Count + b) / 2 }
func (c *Ops) AbsRaw() runar.Bigint   { return runar.Abs(c.Count >> 1) }
func (c *Ops) Index() runar.Bigint    { return c.Cells[c.Count>>1] }

// Go's own min and max, which the Rúnar compiler accepts too.
func (c *Ops) MinSquare(b runar.Bigint) runar.Bigint { return min(c.Count*c.Count, b) }
func (c *Ops) MaxRaw(b runar.Bigint) runar.Bigint    { return max(b, c.Count>>1) }
func (c *Ops) MinPlain(b runar.Bigint) runar.Bigint  { return min(c.Count*2, b, 100) }
