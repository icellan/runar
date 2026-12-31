package compiler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
)

// F-0290: a property's initial value past 2^53 - 1 was written as a bare JSON
// number, in the artifact (`anf.properties` and `stateFields`) and in the IR
// JSON. A reader that parses numbers as doubles, the TS SDK included, rounds it.
//
// Proves: compiling the source of the shared vector
// conformance/negatives/f0290-initial-value-shapes.json writes each initial
// value as recorded there, from the source, from the IR this compiler writes,
// and from the older IR that has the integers as bare numbers. Does NOT prove
// how an SDK reads them.

type f0290Case struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Properties  []any  `json:"properties"`
	StateFields []any  `json:"stateFields"`
}

type f0290Fields []struct {
	InitialValue json.RawMessage `json:"initialValue"`
}

func f0290Cases(t *testing.T) []f0290Case {
	t.Helper()
	raw, err := os.ReadFile("../../../conformance/negatives/f0290-initial-value-shapes.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []f0290Case `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("vector has no cases")
	}
	return v.Cases
}

// f0290Texts gives the JSON text of every initialValue; an array stays an array.
func f0290Texts(fields f0290Fields) []any {
	var text func(raw json.RawMessage) any
	text = func(raw json.RawMessage) any {
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return string(raw)
		}
		out := []any{}
		for _, item := range items {
			out = append(out, text(item))
		}
		return out
	}
	out := []any{}
	for _, f := range fields {
		out = append(out, text(f.InitialValue))
	}
	return out
}

func f0290CheckArtifact(t *testing.T, c f0290Case, art *Artifact) {
	t.Helper()
	raw, err := json.Marshal(art)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ANF struct {
			Properties f0290Fields `json:"properties"`
		} `json:"anf"`
		StateFields f0290Fields `json:"stateFields"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if p := f0290Texts(got.ANF.Properties); !reflect.DeepEqual(p, c.Properties) {
		t.Errorf("anf.properties initial values:\n got %v\nwant %v", p, c.Properties)
	}
	if s := f0290Texts(got.StateFields); !reflect.DeepEqual(s, c.StateFields) {
		t.Errorf("stateFields initial values:\n got %v\nwant %v", s, c.StateFields)
	}
}

func TestF0290_InitialValuesPast2p53AreQuoted(t *testing.T) {
	for _, c := range f0290Cases(t) {
		t.Run(c.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), c.Name+".runar.ts")
			if err := os.WriteFile(path, []byte(c.Source), 0o644); err != nil {
				t.Fatal(err)
			}
			opts := CompileOptions{DisableConstantFolding: true}
			direct, err := CompileFromSource(path, opts)
			if err != nil {
				t.Fatal(err)
			}
			f0290CheckArtifact(t, c, direct)

			program, err := CompileSourceToIR(path, opts)
			if err != nil {
				t.Fatal(err)
			}
			irJSON, err := json.Marshal(program)
			if err != nil {
				t.Fatal(err)
			}
			var parsed struct {
				Properties f0290Fields `json:"properties"`
			}
			if err := json.Unmarshal(irJSON, &parsed); err != nil {
				t.Fatal(err)
			}
			if p := f0290Texts(parsed.Properties); !reflect.DeepEqual(p, c.Properties) {
				t.Errorf("IR initial values:\n got %v\nwant %v", p, c.Properties)
			}

			bare := regexp.MustCompile(`"initialValue":"(-?\d+)n"`).ReplaceAll(irJSON, []byte(`"initialValue":$1`))
			if string(bare) == string(irJSON) {
				t.Error("no quoted initial value to turn into a bare number")
			}
			for name, in := range map[string][]byte{"own IR": irJSON, "bare numbers": bare} {
				viaIR, err := CompileFromIRBytes(in, opts)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if viaIR.Script != direct.Script {
					t.Errorf("%s: script differs from the source path", name)
				}
				f0290CheckArtifact(t, c, viaIR)
			}
		})
	}
}
