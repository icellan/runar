package runar

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

func f0447Artifact(init interface{}) *RunarArtifact {
	return &RunarArtifact{
		ContractName: "Big",
		Script:       "51",
		StateFields:  []StateField{{Name: "n", Type: "bigint", Index: 0, InitialValue: init}},
	}
}

// F-0447: a bigint initialValue must survive as the declared number. The state
// word is 8 bytes, so 2^64 cannot be serialized: it has to be held exactly and
// then refused by SerializeState, never written as 0. Proves construction and
// state serialization; does not exercise deploy/call.
func TestF0447_InitialValueAboveInt64IsNotTruncated(t *testing.T) {
	for _, s := range []string{"18446744073709551616n", "-18446744073709551617n", "9223372036854775808n"} {
		art := f0447Artifact(s)
		c := NewRunarContract(art, nil)
		want, _ := new(big.Int).SetString(strings.TrimSuffix(s, "n"), 10)
		got, ok := c.GetState()["n"].(*big.Int)
		if !ok || got.Cmp(want) != 0 {
			t.Fatalf("%s: state = %v (%T), want *big.Int %s", s, c.GetState()["n"], c.GetState()["n"], want)
		}
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), want.String()+" does not fit") {
					t.Fatalf("%s: SerializeState: got %v, want a does-not-fit refusal", s, r)
				}
			}()
			SerializeState(art.StateFields, c.GetState())
		}()
	}
	// Values that fit keep the int64 representation.
	if v := NewRunarContract(f0447Artifact("-42n"), nil).GetState()["n"]; v != int64(-42) {
		t.Fatalf("-42n: state = %v (%T), want int64(-42)", v, v)
	}
}

// F-0447: an initialValue that is not an integer is refused, not partially
// parsed ("12x3n" used to become 12) or rounded.
func TestF0447_MalformedInitialValueRefused(t *testing.T) {
	for _, init := range []interface{}{"12x3n", "xn", "n", "+5n", "12nn", 1.5, float64(1 << 60), true} {
		init := init
		t.Run(fmt.Sprintf("%T_%v", init, init), func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "initialValue that is not an integer") {
					t.Fatalf("got %v, want a refusal", r)
				}
			}()
			NewRunarContract(f0447Artifact(init), nil)
		})
	}
	// A restore replaces state from the chain, so it refuses nothing and does
	// not seed a value it could not read.
	c := newRunarContract(f0447Artifact("12x3n"), nil, false)
	if v, ok := c.state["n"]; ok {
		t.Fatalf("restore seeded %v from a malformed initialValue", v)
	}
}

// F-0447: the Go compiler writes a bigint initialValue as a bare JSON number.
// Decoding an artifact must keep it exact, not round it through float64.
func TestF0447_BareJSONNumberInitialValueIsExact(t *testing.T) {
	art := d12Compile(t, "Z", `import { StatefulSmartContract } from 'runar-lang';
class Z extends StatefulSmartContract {
  a: bigint = 1152921504606846976n;
  b: bigint = -9007199254740993n;
  d: bigint = 5n;
  constructor() { super(); }
  public spend() { this.a = this.a + this.b + this.d; }
}`)
	state := NewRunarContract(art, nil).GetState()
	for name, want := range map[string]string{"a": "1152921504606846976", "b": "-9007199254740993", "d": "5"} {
		if got := fmt.Sprint(state[name]); got != want {
			t.Errorf("%s = %s (%T), want %s", name, got, state[name], want)
		}
	}
	// The exact number survives a re-encode of the artifact.
	raw, err := json.Marshal(art)
	if err != nil {
		t.Fatal(err)
	}
	var again RunarArtifact
	if err := json.Unmarshal(raw, &again); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(NewRunarContract(&again, nil).GetState()["b"]); got != "-9007199254740993" {
		t.Errorf("after re-encode: b = %s", got)
	}
}
