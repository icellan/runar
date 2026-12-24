package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

// F-0164 (part A): S1 (unique property names) and S2 (def-before-use;
// parameters are always in scope) on the --ir path. Each case mutates the
// oracle-price golden IR. F-0164 R2 (a bare parameter key with a dead
// same-name rebinding after the call) is KNOWN OPEN and not asserted here;
// see conformance/negatives/ir-def-before-use.test.ts.
//
// Proves: CompileFromIRBytes refuses each hostile shape with the shared
// diagnostic, and the golden plus an unshadowed bare-parameter ref still
// compile. Does NOT prove anything about the D25 rebinding (R1), helper
// leftovers (R3) or load_param reading a binding (R4); those stay open.

func f0164Oracle(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "conformance", "tests", "oracle-price", "expected-ir.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func f0164Settle(p map[string]any) map[string]any {
	for _, m := range p["methods"].([]any) {
		if mm := m.(map[string]any); mm["name"] == "settle" {
			return mm
		}
	}
	panic("no settle")
}

func f0164Binding(m map[string]any, name string) (int, map[string]any) {
	for i, b := range m["body"].([]any) {
		if bb := b.(map[string]any); bb["name"] == name {
			return i, bb["value"].(map[string]any)
		}
	}
	panic("no binding " + name)
}

func f0164Insert(m map[string]any, at int, bs ...any) {
	body := m["body"].([]any)
	out := append([]any{}, body[:at]...)
	out = append(out, bs...)
	m["body"] = append(out, body[at:]...)
}

func f0164Compile(t *testing.T, p map[string]any) error {
	t.Helper()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = CompileFromIRBytes(data)
	return err
}

func TestF0164_RefScope_IR(t *testing.T) {
	cases := []struct {
		name string
		edit func(p map[string]any)
		want string
	}{
		{"forward reference", func(p map[string]any) {
			_, v := f0164Binding(f0164Settle(p), "t10")
			v["left"] = "t12"
		}, ir.UndefinedRefMessage("settle", "t10", "t12")},
		{"unknown reference", func(p map[string]any) {
			_, v := f0164Binding(f0164Settle(p), "t14")
			v["args"].([]any)[1] = "nowhere"
		}, ir.UndefinedRefMessage("settle", "t14", "nowhere")},
		{"helper reads a caller binding", func(p map[string]any) {
			s := f0164Settle(p)
			i, _ := f0164Binding(s, "t11")
			f0164Insert(s, i+1,
				map[string]any{"name": "hc", "value": map[string]any{"kind": "method_call", "object": "this", "method": "h", "args": []any{}}},
				map[string]any{"name": "ha", "value": map[string]any{"kind": "assert", "value": "hc"}})
			p["methods"] = append(p["methods"].([]any), map[string]any{"name": "h", "params": []any{}, "isPublic": false,
				"body": []any{map[string]any{"name": "r", "value": map[string]any{"kind": "bin_op", "op": ">", "left": "t8", "right": "t9"}}}})
		}, ir.UndefinedRefMessage("h", "r", "t8")},
		{"duplicate property name", func(p map[string]any) {
			p["properties"] = append(p["properties"].([]any), map[string]any{"name": "receiver", "type": "PubKey", "readonly": true})
		}, ir.DuplicatePropertyMessage("receiver")},
	}
	for _, c := range cases {
		p := f0164Oracle(t)
		c.edit(p)
		err := f0164Compile(t, p)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
}

func TestF0164_RefScope_Controls(t *testing.T) {
	if err := f0164Compile(t, f0164Oracle(t)); err != nil {
		t.Fatalf("oracle-price golden refused: %v", err)
	}
	p := f0164Oracle(t)
	_, v := f0164Binding(f0164Settle(p), "t10")
	v["left"] = "price" // bare parameter, no binding named price
	if err := f0164Compile(t, p); err != nil {
		t.Fatalf("unshadowed bare parameter ref refused: %v", err)
	}
	// Option (c): a method_call object is not checked; an unbound one loads.
	p = f0164Oracle(t)
	s := f0164Settle(p)
	i, _ := f0164Binding(s, "t11")
	f0164Insert(s, i+1,
		map[string]any{"name": "hc", "value": map[string]any{"kind": "method_call", "object": "c", "method": "h", "args": []any{"t10"}}},
		map[string]any{"name": "ha", "value": map[string]any{"kind": "assert", "value": "hc"}})
	p["methods"] = append(p["methods"].([]any), map[string]any{"name": "h", "params": []any{map[string]any{"name": "q", "type": "boolean"}}, "isPublic": false,
		"body": []any{map[string]any{"name": "r", "value": map[string]any{"kind": "load_param", "name": "q"}}}})
	if err := f0164Compile(t, p); err != nil {
		t.Fatalf("method_call with an unbound object refused: %v", err)
	}
}
