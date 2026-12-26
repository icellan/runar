package runar

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// F-0447: RabinSig / RabinPubKey are bigint aliases, so their initialValue
// follows the bigint rule: exact above 2^53, non-integers refused. Proves
// decoding, construction and state serialization of hand-built artifacts.
func TestF0447_NumericAliasInitialValues(t *testing.T) {
	load := func(t *testing.T, typ, init string) *RunarArtifact {
		t.Helper()
		var field StateField
		raw := fmt.Sprintf(`{"name":"n","type":%q,"index":0,"initialValue":%s}`, typ, init)
		if strings.HasPrefix(typ, "FixedArray<") {
			raw = strings.TrimSuffix(raw, "}") +
				`,"fixedArray":{"elementType":"bigint","length":2,"syntheticNames":["n__0","n__1"]}}`
		}
		if err := json.Unmarshal([]byte(raw), &field); err != nil {
			t.Fatal(err)
		}
		return &RunarArtifact{ContractName: "R", Script: "51", StateFields: []StateField{field}}
	}
	const big53 = "0100000000002000" // 2^53 + 1
	for _, typ := range []string{"bigint", "int", "RabinSig", "RabinPubKey"} {
		for _, c := range []struct{ typ, init, want string }{
			{typ, "9007199254740993", big53},
			{"FixedArray<" + typ + ", 2>", `[9007199254740993,"5n"]`, big53 + "0500000000000000"},
		} {
			art := load(t, c.typ, c.init)
			if got := SerializeState(art.StateFields, NewRunarContract(art, nil).GetState()); got != c.want {
				t.Errorf("%s: state = %s, want %s", c.typ, got, c.want)
			}
		}
		for _, c := range []struct{ typ, init string }{
			{typ, `"12x3n"`}, {"FixedArray<" + typ + ", 2>", `["0n","12x3n"]`},
		} {
			art := load(t, c.typ, c.init)
			func() {
				defer func() {
					if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "initialValue that is not an integer") {
						t.Errorf("%s %s: got %v, want a refusal", c.typ, c.init, r)
					}
				}()
				NewRunarContract(art, nil)
			}()
		}
	}
}

// F-0447: a float64 above 2^53-1 is no longer the integer the caller meant, so
// state serialization refuses it, as nativeInteger does for constructor args.
func TestF0447_SerializeStateRefusesUnsafeFloat(t *testing.T) {
	for _, typ := range []string{"bigint", "int", "RabinSig", "RabinPubKey"} {
		fields := []StateField{{Name: "n", Type: typ}}
		for _, v := range []float64{1 << 53, -(1 << 53), 1 << 60} {
			func() {
				defer func() {
					if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "2^53") {
						t.Errorf("%s %v: got %v, want a refusal", typ, v, r)
					}
				}()
				SerializeState(fields, map[string]interface{}{"n": v})
			}()
		}
		if got := SerializeState(fields, map[string]interface{}{"n": float64(1<<53 - 1)}); got != "ffffffffffff1f00" {
			t.Errorf("%s: 2^53-1 = %s", typ, got)
		}
	}
}
