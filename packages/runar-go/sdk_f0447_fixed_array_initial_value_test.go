package runar

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// F-0447: the Go compiler writes FixedArray initialValue leaves as bare JSON
// numbers too. They follow the scalar rule: exact above 2^53, nested arrays
// included. Proves construction and state serialization of a compiled artifact;
// does not execute the script or cover the ANF interpreter's property values.
func TestF0447_FixedArrayBareNumberLeavesAreExact(t *testing.T) {
	art := d12Compile(t, "Z", `import { StatefulSmartContract, FixedArray } from 'runar-lang';
class Z extends StatefulSmartContract {
  xs: FixedArray<bigint, 2> = [9007199254740993n, -9223372036854775807n];
  g: FixedArray<FixedArray<bigint, 2>, 2> = [[1152921504606846977n, 5n], [-9007199254740993n, 0n]];
  constructor() { super(); }
  public spend() { this.xs[0] = this.xs[1] + this.g[0][0]; }
}`)
	got := SerializeState(art.StateFields, NewRunarContract(art, nil).GetState())
	want := "0100000000002000" + "ffffffffffffffff" +
		"0100000000000010" + "0500000000000000" + "0100000000002080" + "0000000000000000" + zeroOutpointHash
	if got != want {
		t.Fatalf("state = %s, want %s", got, want)
	}
}

// F-0447: a FixedArray leaf that is not an integer, or an array of the wrong
// shape, is refused on a fresh contract and left unseeded on a restore.
func TestF0447_FixedArrayMalformedInitialValueRefused(t *testing.T) {
	for _, init := range []string{
		`["12x3n","0n"]`, `[1.5,0]`, `[null,0]`, `[[0],0]`, `["0n"]`, `["0n","0n","0n"]`, `"0n"`,
	} {
		var field StateField
		raw := `{"name":"xs","type":"FixedArray<bigint, 2>","index":0,"initialValue":` + init +
			`,"fixedArray":{"elementType":"bigint","length":2,"syntheticNames":["xs__0","xs__1"]}}`
		if err := json.Unmarshal([]byte(raw), &field); err != nil {
			t.Fatal(err)
		}
		art := &RunarArtifact{ContractName: "Arr", Script: "51", StateFields: []StateField{field}}
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(fmt.Sprint(r), "initialValue that is not an integer") {
					t.Errorf("%s: got %v, want a refusal", init, r)
				}
			}()
			NewRunarContract(art, nil)
		}()
		if v, ok := newRunarContract(art, nil, false).state["xs"]; ok {
			t.Errorf("%s: restore seeded %v", init, v)
		}
	}
}
