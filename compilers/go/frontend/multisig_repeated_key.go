package frontend

import (
	"fmt"
	"strings"
)

// F-0935 (warning): a key listed twice in one checkMultiSig key list.
//
// OP_CHECKMULTISIG treats every entry of the list as a separate key, so the
// holder of a key listed twice can supply two of the required signatures. This
// can be meant (a weighted signer), so it is a warning. Port of
// packages/runar-compiler/src/passes/multisig-repeated-key.ts; see its header
// for what the rule does not follow.

// RepeatedMultiSigKeyMessage is the shared F-0935 warning text.
func RepeatedMultiSigKeyMessage(method, key string) string {
	return fmt.Sprintf("checkMultiSig() in method '%s' lists the key '%s' more than once; each listing counts as a "+
		"separate key, so the holder of that key can supply more than one of the required signatures", method, key)
}

// multiSigKey names a key: id is equal for equal keys, shown goes in the text.
func multiSigKey(e Expression) (id, shown string, ok bool) {
	switch x := e.(type) {
	case Identifier:
		return "local " + x.Name, x.Name, true
	case PropertyAccessExpr:
		return "this " + x.Property, x.Property, true
	case ByteStringLiteral:
		v := strings.ToLower(x.Value)
		return "hex " + v, v, true
	case IndexAccessExpr:
		base, name, baseOK := multiSigKey(x.Object)
		index, isLit := x.Index.(BigIntLiteral)
		if !baseOK || !isLit || index.Value == nil {
			return "", "", false
		}
		at := "[" + index.Value.String() + "]"
		return base + at, name + at, true
	}
	return "", "", false
}

// literalSet is an ordered set of array literals, by identity (the address of
// the first element): `k = k` or `c ? k : k` must not grow it.
type literalSet struct {
	items [][]Expression
	seen  map[*Expression]bool
}

func newLiteralSet() *literalSet { return &literalSet{seen: map[*Expression]bool{}} }

// add reports whether keys is new. An empty list has no key to repeat.
func (s *literalSet) add(keys []Expression) bool {
	if len(keys) == 0 || s.seen[&keys[0]] {
		return false
	}
	s.seen[&keys[0]] = true
	s.items = append(s.items, keys)
	return true
}

type repeatedKeyWalk struct {
	method string
	// lists holds every array literal a local was given so far.
	lists map[string]*literalSet
	// checked holds the literals already checked in this method.
	checked *literalSet
	out     []string
}

// repeatedMultiSigKeyWarnings returns the F-0935 warning texts, in source order.
func repeatedMultiSigKeyWarnings(contract *ContractNode) []string {
	w := &repeatedKeyWalk{}
	for _, m := range contract.Methods {
		w.method = m.Name
		w.lists = map[string]*literalSet{}
		w.checked = newLiteralSet()
		w.stmts(m.Body)
	}
	return w.out
}

func (w *repeatedKeyWalk) collect(e Expression, into *literalSet) {
	switch x := e.(type) {
	case ArrayLiteralExpr:
		into.add(x.Elements)
	case Identifier:
		if from := w.lists[x.Name]; from != nil && from != into {
			for _, keys := range from.items {
				into.add(keys)
			}
		}
	case TernaryExpr:
		w.collect(x.Consequent, into)
		w.collect(x.Alternate, into)
	}
}

func (w *repeatedKeyWalk) give(name string, value Expression) {
	if w.lists[name] == nil {
		w.lists[name] = newLiteralSet()
	}
	w.collect(value, w.lists[name])
}

func (w *repeatedKeyWalk) check(keys []Expression) {
	seen := map[string]bool{}
	for _, k := range keys {
		id, shown, ok := multiSigKey(k)
		if !ok {
			continue
		}
		if !seen[id] {
			seen[id] = true
			continue
		}
		text := RepeatedMultiSigKeyMessage(w.method, shown)
		known := false
		for _, t := range w.out {
			known = known || t == text
		}
		if !known {
			w.out = append(w.out, text)
		}
	}
}

func (w *repeatedKeyWalk) stmts(list []Statement) {
	for _, st := range list {
		switch s := st.(type) {
		case VariableDeclStmt:
			w.expr(s.Init)
			w.give(s.Name, s.Init)
		case AssignmentStmt:
			w.expr(s.Value)
			if target, ok := s.Target.(Identifier); ok {
				w.give(target.Name, s.Value)
			}
		case IfStmt:
			w.expr(s.Condition)
			w.stmts(s.Then)
			w.stmts(s.Else)
		case ForStmt:
			w.stmts(s.Body)
		case ReturnStmt:
			w.expr(s.Value)
		case ExpressionStmt:
			w.expr(s.Expr)
		}
	}
}

func (w *repeatedKeyWalk) expr(e Expression) {
	switch x := e.(type) {
	case CallExpr:
		w.expr(x.Callee)
		for _, a := range x.Args {
			w.expr(a)
		}
		if callee, ok := x.Callee.(Identifier); ok && callee.Name == "checkMultiSig" && len(x.Args) == 2 {
			found := newLiteralSet()
			w.collect(x.Args[1], found)
			for _, keys := range found.items {
				if w.checked.add(keys) {
					w.check(keys)
				}
			}
		}
	case BinaryExpr:
		w.expr(x.Left)
		w.expr(x.Right)
	case UnaryExpr:
		w.expr(x.Operand)
	case IncrementExpr:
		w.expr(x.Operand)
	case DecrementExpr:
		w.expr(x.Operand)
	case TernaryExpr:
		w.expr(x.Condition)
		w.expr(x.Consequent)
		w.expr(x.Alternate)
	case IndexAccessExpr:
		w.expr(x.Object)
		w.expr(x.Index)
	case MemberExpr:
		w.expr(x.Object)
	case ArrayLiteralExpr:
		for _, el := range x.Elements {
			w.expr(el)
		}
	}
}
