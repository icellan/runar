package runar

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// F-0448 follow-up: the tracked state of a FixedArray field. A call whose state
// the interpreter derives left the compiler's scalar names (`grid__0`) in the
// tracked state next to the grouped `grid`, and those won over a grouped value
// written later by Outputs, NewState or SetState.
//
// Proves: after each of these the tracked locking script is output 0's (or that
// of the value set), and the next call builds on it. Go matches the shared
// vector conformance/sdk-call/array-outputs-then-call.json through Call and
// through PrepareCall + FinalizeCall; @bsv/sdk Spend accepts every input of it.
// Does NOT prove: anything for an artifact without ANF, or acceptance by a node.

type f0448ArrayVector struct {
	Artifact     RunarArtifact
	PrivKeyHex   string
	ContractUtxo UTXO
	FundingUtxos []UTXO
	Outputs      []struct {
		Satoshis int64
		State    struct{ Grid []int64 }
	}
	First, WithOutputs, After struct{ PreparedTxHex, Sighash, BroadcastTxHex string }
}

type f0448ArraySetup struct {
	f0448ArrayVector
	c        *RunarContract
	provider f0448Node
	signer   Signer
	address  string
}

func newF0448ArraySetup(t *testing.T) *f0448ArraySetup {
	t.Helper()
	raw, err := os.ReadFile("../../conformance/sdk-call/array-outputs-then-call.json")
	if err != nil {
		t.Fatal(err)
	}
	s := &f0448ArraySetup{provider: f0448Node{NewMockProvider("testnet")}}
	if err := json.Unmarshal(raw, &s.f0448ArrayVector); err != nil {
		t.Fatal(err)
	}
	if len(s.Outputs) != 1 || len(s.FundingUtxos) != 3 || s.After.BroadcastTxHex == "" {
		t.Fatal("the vector is incomplete")
	}
	if s.signer, err = NewLocalSigner(s.PrivKeyHex); err != nil {
		t.Fatal(err)
	}
	if s.address, err = s.signer.GetAddress(); err != nil {
		t.Fatal(err)
	}
	s.provider.AddContractUtxo("contract", &s.ContractUtxo)
	if s.c, err = FromUtxo(&s.Artifact, s.ContractUtxo); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *f0448ArraySetup) options() *CallOptions {
	return &CallOptions{Outputs: []OutputSpec{{
		Satoshis: s.Outputs[0].Satoshis, State: map[string]interface{}{"grid": s.Outputs[0].State.Grid},
	}}}
}

// bump makes call number i and checks the tracked state against the chain.
func (s *f0448ArraySetup) bump(t *testing.T, i int, options *CallOptions, viaPrepare bool, grid string) {
	t.Helper()
	s.provider.AddUtxo(s.address, s.FundingUtxos[i])
	if viaPrepare {
		want := []struct{ PreparedTxHex, Sighash, BroadcastTxHex string }{s.First, s.WithOutputs, s.After}[i]
		prepared, err := s.c.PrepareCall("bump", nil, s.provider, s.signer, options)
		if err != nil {
			t.Fatalf("prepare %d: %v", i, err)
		}
		if prepared.TxHex != want.PreparedTxHex || prepared.Sighash != want.Sighash {
			t.Errorf("call %d: prepared tx or sighash differs from the vector", i)
		}
		if _, _, err := s.c.FinalizeCall(prepared, nil, s.provider); err != nil {
			t.Fatalf("finalize %d: %v", i, err)
		}
	} else if _, _, err := s.c.Call("bump", nil, s.provider, s.signer, options); err != nil {
		t.Fatalf("call %d: %v", i, err)
	}
	if got := fmt.Sprint(s.c.GetState()["grid"]); got != grid {
		t.Errorf("call %d: grid = %s, want %s", i, got, grid)
	}
	if s.c.GetLockingScript() != s.c.GetCurrentUtxo().Script {
		t.Errorf("call %d: the tracked locking script is not output 0's", i)
	}
}

func TestF0448_ArrayStateMatchesSharedVector(t *testing.T) {
	for _, viaPrepare := range []bool{false, true} {
		s := newF0448ArraySetup(t)
		s.bump(t, 0, nil, viaPrepare, "[2 2]")
		s.bump(t, 1, s.options(), viaPrepare, "[3 2]")
		s.bump(t, 2, nil, viaPrepare, "[4 2]")
		sent := s.provider.GetBroadcastedTxs()
		for i, want := range []string{s.First.BroadcastTxHex, s.WithOutputs.BroadcastTxHex, s.After.BroadcastTxHex} {
			if len(sent) != 3 || sent[i] != want {
				t.Errorf("call %d (prepare %v): broadcast tx differs from the vector", i, viaPrepare)
			}
		}
	}
}

func TestF0448_NewStateAndSetStateReplaceTheArray(t *testing.T) {
	s := newF0448ArraySetup(t)
	s.bump(t, 0, nil, false, "[2 2]")
	s.bump(t, 1, &CallOptions{NewState: map[string]interface{}{"grid": []int64{3, 2}}}, false, "[3 2]")
	if got := s.provider.GetBroadcastedTxs()[1]; got != s.WithOutputs.BroadcastTxHex {
		t.Error("NewState built another transaction than Outputs with the same state")
	}

	// scriptOf is the script of a contract that never held another grid.
	scriptOf := func(grid ...int64) string {
		c := NewRunarContract(&s.Artifact, nil)
		c.SetState(map[string]interface{}{"grid": grid, "_spentOutpointHash": s.c.GetState()["_spentOutpointHash"]})
		return c.GetLockingScript()
	}
	s.c.SetState(map[string]interface{}{"grid": []int64{7, 8}})
	if s.c.GetLockingScript() != scriptOf(7, 8) {
		t.Error("SetState with a grouped value left the old locking script")
	}
	s.c.SetState(map[string]interface{}{"grid__1": int64(9)})
	if s.c.GetLockingScript() != scriptOf(7, 9) || fmt.Sprint(s.c.GetState()["grid"]) != "[7 9]" {
		t.Errorf("SetState with one element: grid = %v", s.c.GetState()["grid"])
	}
	s.c.SetState(map[string]interface{}{"grid": []int64{3, 2}})
	s.bump(t, 2, nil, false, "[4 2]")
	if got := s.provider.GetBroadcastedTxs()[2]; got != s.After.BroadcastTxHex {
		t.Error("the call after SetState differs from the vector")
	}
}
