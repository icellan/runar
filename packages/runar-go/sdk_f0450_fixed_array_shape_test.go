package runar

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// F-0450 (CL-BUG-302): SerializeState flattened a grouped FixedArray value
// without looking at its shape. [[1,2,3],[4]] in a 2x2 field has four leaves,
// so it was written as [[1,2],[3,4]], and extra leaves were dropped.
//
// Proves: a value whose length differs from the declared one at any depth is
// refused by SerializeState, and Deploy and Call return that as an error with
// nothing broadcast; typed nested slices and arrays are accepted.
// Does NOT prove: that a well-shaped state is the one the method expects.
const f0450Src = `class Grid extends StatefulSmartContract {
  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];
  constructor() { super(); }
  public bump() {
    this.grid[0][0] = this.grid[0][0] + 1n;
    assert(true);
  }
}`

func f0450Artifact(t *testing.T) *RunarArtifact {
	t.Helper()
	path := t.TempDir() + "/Grid.runar.ts"
	if err := os.WriteFile(path, []byte(f0450Src), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "../../compilers/go", "--source", path).Output()
	if err != nil {
		t.Fatalf("compile Grid: %v", err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(out, &art); err != nil {
		t.Fatal(err)
	}
	return &art
}

func f0450Setup(t *testing.T) (*RunarContract, *MockProvider, Signer) {
	t.Helper()
	signer, err := NewLocalSigner(strings.Repeat("00", 31) + "03")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := signer.GetAddress()
	provider := NewMockProvider("testnet")
	for _, txid := range []string{"aa", "bb"} {
		provider.AddUtxo(addr, UTXO{Txid: strings.Repeat(txid, 32), Satoshis: 500000, Script: BuildP2PKHScript(addr)})
	}
	return NewRunarContract(f0450Artifact(t), nil), provider, signer
}

type anySlice = []interface{}

func TestF0450_DeployRefusesAMisshapedGrid(t *testing.T) {
	c, provider, signer := f0450Setup(t)
	for _, tc := range []struct {
		grid interface{}
		want string
	}{
		{anySlice{anySlice{1, 2, 3}, anySlice{4, 5}}, `"grid[0]" must have 2 elements, got 3`},
		{anySlice{anySlice{1, 2, 3}, anySlice{4}}, `"grid[0]" must have 2 elements, got 3`},
		{[][]int64{{1, 2}, {3}}, `"grid[1]" must have 2 elements, got 1`},
		{[][]int64{{1, 2}, {3, 4}, {5, 6}}, `"grid" must have 2 elements, got 3`},
		{anySlice{1, 2, 3, 4}, `"grid" must have 2 elements, got 4`},
		{anySlice{1, 2}, `"grid[0]" must be an array of 2 elements, got int`},
		{7, `"grid" must be an array of 2 elements, got int`},
	} {
		c.SetState(map[string]interface{}{"grid": tc.grid})
		_, _, err := c.Deploy(provider, signer, DeployOptions{Satoshis: 5000})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Deploy with grid %v: want an error with %q, got %v", tc.grid, tc.want, err)
		}
	}
	if n := len(provider.GetBroadcastedTxs()); n != 0 {
		t.Fatalf("%d broadcasts, want none", n)
	}
}

func TestF0450_CallRefusesAMisshapedGrid(t *testing.T) {
	c, provider, signer := f0450Setup(t)
	if _, _, err := c.Deploy(provider, signer, DeployOptions{Satoshis: 5000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	bad := map[string]interface{}{"grid": anySlice{anySlice{1, 2, 3}, anySlice{4}}}
	const want = `"grid[0]" must have 2 elements, got 3`
	for name, options := range map[string]*CallOptions{
		"NewState": {NewState: bad},
		"Outputs":  {Outputs: []OutputSpec{{Satoshis: 5000, State: bad}}},
	} {
		if _, _, err := c.Call("bump", nil, provider, signer, options); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: want an error with %q, got %v", name, want, err)
		}
	}
	good := copyStateMap(c.GetState())
	c.SetState(bad)
	if _, _, err := c.Call("bump", nil, provider, signer, nil); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("tracked state: want an error with %q, got %v", want, err)
	}
	if n := len(provider.GetBroadcastedTxs()); n != 1 {
		t.Fatalf("%d broadcasts, want only the deploy", n)
	}
	c.SetState(good)
	if _, _, err := c.Call("bump", nil, provider, signer, nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	if got := fmt.Sprint(c.GetState()["grid"]); got != "[[2 2] [3 4]]" {
		t.Fatalf("grid = %s after bump", got)
	}
}

func TestF0450_TypedNestedSlicesAreAccepted(t *testing.T) {
	fields := f0450Artifact(t).StateFields
	want := "0100000000000000" + "0200000000000000" + "0300000000000000" + "0400000000000000" + zeroOutpointHash
	for _, grid := range []interface{}{
		anySlice{anySlice{1, 2}, anySlice{3, 4}},
		[][]int64{{1, 2}, {3, 4}},
		[2][2]int{{1, 2}, {3, 4}},
		[][]*big.Int{{big.NewInt(1), big.NewInt(2)}, {big.NewInt(3), big.NewInt(4)}},
	} {
		if got := SerializeState(fields, map[string]interface{}{"grid": grid, "_spentOutpointHash": zeroOutpointHash}); got != want {
			t.Errorf("%T: %s, want %s", grid, got, want)
		}
	}
	// The individual leaf names still win; a complete set needs no grouped value.
	leaves := map[string]interface{}{"grid__0__0": 1, "grid__0__1": 2, "grid__1__0": 3, "grid__1__1": 4, "_spentOutpointHash": zeroOutpointHash}
	if got := SerializeState(fields, leaves); got != want {
		t.Errorf("leaf names: %s, want %s", got, want)
	}
}

// A []byte is one value, not a list of integers.
func TestF0450_ByteSliceIsNotAnArray(t *testing.T) {
	for _, v := range []interface{}{[]byte{1, 2}, [2]byte{1, 2}, ByteString("0102"), nil, "ab", 7} {
		if got := asInterfaceSlice(v); got != nil {
			t.Errorf("asInterfaceSlice(%T) = %v, want nil", v, got)
		}
	}
}

// The shared fixture state-nested-fixed-array deploys grid = [[1,2,3],[4,5,6]]
// and after = 7. The same grid as a typed slice gives the same bytes; a grid
// with a moved row boundary holds the same six leaves and is refused.
func TestF0450_TypedSliceMatchesSharedVector(t *testing.T) {
	dir := "../../conformance/sdk-output/tests/state-nested-fixed-array/"
	raw, err := os.ReadFile(dir + "input.json")
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile(dir + "expected-locking.hex")
	if err != nil {
		t.Fatal(err)
	}
	var input struct{ Artifact RunarArtifact }
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(golden))
	c := NewRunarContract(&input.Artifact, nil)
	if got := c.GetLockingScript(); got != want {
		t.Error("the declared initial state differs from the shared vector")
	}
	c.SetState(map[string]interface{}{"grid": [][]int64{{1, 2, 3}, {4, 5, 6}}})
	if got := c.GetLockingScript(); got != want {
		t.Error("a typed slice differs from the shared vector")
	}
	provider := NewMockProvider("testnet")
	c.SetState(map[string]interface{}{"grid": [][]int64{{1, 2, 3, 4}, {5, 6}}})
	_, _, err = c.Deploy(provider, NewMockSigner("", ""), DeployOptions{Satoshis: 5000})
	if err == nil || !strings.Contains(err.Error(), `"grid[0]" must have 3 elements, got 4`) {
		t.Errorf("moved row boundary: want a shape error, got %v", err)
	}
	if n := len(provider.GetBroadcastedTxs()); n != 0 {
		t.Errorf("%d broadcasts, want none", n)
	}
}
