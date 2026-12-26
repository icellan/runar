package runar

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0448 (CL-BUG-292). Two defects in calls to a method that emits two
// addOutput continuations:
//   - with CallOptions.Outputs, the SDK tracked Outputs[0] as the next contract
//     UTXO but left the tracked state at its pre-call value;
//   - without them, it built ONE continuation, which the covenant rejects.
//
// Proves: the state follows Outputs[0] and the next call builds on it (both
// calls pass MockProvider's script validation); without Outputs, Call and
// PrepareCall refuse before anything is broadcast, NewState included; the
// tracked state then stays put.
// Does NOT prove: that the caller's Outputs match what the method emits (the
// covenant does that), or anything for an artifact without ANF.
const f0448Src = `class Splitter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
  public split() {
    this.addOutput(1000n, this.count + 1n);
    this.addOutput(1000n, this.count + 100n);
  }
  public inc() { this.count = this.count + 1n; }
}`

func f0448Deployed(t *testing.T) (*RunarContract, *MockProvider, Signer) {
	t.Helper()
	path := t.TempDir() + "/Splitter.runar.ts"
	if err := os.WriteFile(path, []byte(f0448Src), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "../../compilers/go", "--source", path).Output()
	if err != nil {
		t.Fatalf("compile Splitter: %v", err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(out, &art); err != nil {
		t.Fatal(err)
	}
	signer, err := NewLocalSigner(strings.Repeat("00", 31) + "03")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := signer.GetAddress()
	provider := NewMockProvider("testnet")
	for _, txid := range []string{"aa", "bb", "cc"} {
		provider.AddUtxo(addr, UTXO{Txid: strings.Repeat(txid, 32), Satoshis: 500000, Script: BuildP2PKHScript(addr)})
	}
	c := NewRunarContract(&art, []interface{}{int64(5)})
	if _, _, err := c.Deploy(provider, signer, DeployOptions{Satoshis: 5000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	return c, provider, signer
}

func f0448Count(c *RunarContract) int64 { return anfToBigInt(c.GetState()["count"]).Int64() }

func TestF0448_StateFollowsTheFirstOutput(t *testing.T) {
	c, provider, signer := f0448Deployed(t)
	options := &CallOptions{Outputs: []OutputSpec{
		{Satoshis: 1000, State: map[string]interface{}{"count": int64(6)}},
		{Satoshis: 1000, State: map[string]interface{}{"count": int64(105)}},
	}}
	c.Connect(provider, signer)
	if _, err := c.PrepareCall("split", nil, provider, signer, options); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if got := f0448Count(c); got != 5 {
		t.Fatalf("PrepareCall moved the state to %d", got)
	}
	if _, _, err := c.Call("split", nil, provider, signer, options); err != nil {
		t.Fatalf("split: %v", err)
	}
	if got := f0448Count(c); got != 6 {
		t.Fatalf("count = %d after split, want Outputs[0]'s 6", got)
	}
	if _, _, err := c.Call("inc", nil, provider, signer, nil); err != nil {
		t.Fatalf("inc: %v", err)
	}
	if got := f0448Count(c); got != 7 {
		t.Fatalf("count = %d after inc, want 7", got)
	}
}

func TestF0448_TwoContinuationsWithoutOutputsAreRefused(t *testing.T) {
	c, provider, signer := f0448Deployed(t)
	for _, options := range []*CallOptions{nil, {NewState: map[string]interface{}{"count": int64(6)}}} {
		_, _, callErr := c.Call("split", nil, provider, signer, options)
		_, prepErr := c.PrepareCall("split", nil, provider, signer, options)
		for _, err := range []error{callErr, prepErr} {
			if err == nil || !strings.Contains(err.Error(), "2 state continuations") || !strings.Contains(err.Error(), "CallOptions.Outputs") {
				t.Fatalf("options %+v: want a refusal naming CallOptions.Outputs, got %v", options, err)
			}
		}
	}
	if n := len(provider.GetBroadcastedTxs()); n != 1 {
		t.Fatalf("%d broadcasts, want only the deploy", n)
	}
	if got := f0448Count(c); got != 5 {
		t.Fatalf("count = %d, want 5", got)
	}
}

// f0448Node returns the real txid of a broadcast, as a node does; MockProvider
// makes one up, and the second call spends an output of the first.
type f0448Node struct{ *MockProvider }

func (n f0448Node) Broadcast(tx *transaction.Transaction) (string, error) {
	if _, err := n.MockProvider.Broadcast(tx); err != nil {
		return "", err
	}
	txid := tx.TxID().String()
	n.AddContractUtxo(txid, &UTXO{Txid: txid, Satoshis: int64(tx.Outputs[0].Satoshis), Script: tx.Outputs[0].LockingScript.String()})
	return txid, nil
}

// Vector: conformance/sdk-call/outputs-then-call.json, shared by all seven SDKs
// and stamped by the TS SDK, whose MockProvider ran the scripts. Go builds the
// same bytes for a call with Outputs and for the call after it, through Call and
// through PrepareCall + FinalizeCall.
func TestF0448_MatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-call/outputs-then-call.json")
	if err != nil {
		t.Fatal(err)
	}
	type call struct{ PreparedTxHex, Sighash, BroadcastTxHex string }
	var v struct {
		Artifact                  RunarArtifact
		PrivKeyHex                string
		ContractUtxo, FundingUtxo UTXO
		Outputs                   []struct {
			Satoshis int64
			State    struct{ Count int64 }
		}
		Split, Inc call
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Outputs) != 2 || v.Split.BroadcastTxHex == "" || v.Inc.BroadcastTxHex == "" {
		t.Fatal("the vector is incomplete")
	}
	signer, err := NewLocalSigner(v.PrivKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := signer.GetAddress()
	if err != nil {
		t.Fatal(err)
	}
	options := &CallOptions{}
	for _, o := range v.Outputs {
		options.Outputs = append(options.Outputs, OutputSpec{Satoshis: o.Satoshis, State: map[string]interface{}{"count": o.State.Count}})
	}
	steps := []struct {
		method  string
		options *CallOptions
		want    call
		count   int64
	}{{"split", options, v.Split, 6}, {"inc", nil, v.Inc, 7}}

	for _, viaPrepare := range []bool{false, true} {
		utxo := v.ContractUtxo
		provider := f0448Node{NewMockProvider("testnet")}
		provider.AddContractUtxo("contract", &utxo)
		c, err := FromUtxo(&v.Artifact, utxo)
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range steps {
			if i == 1 {
				provider.AddUtxo(addr, v.FundingUtxo)
			}
			if viaPrepare {
				prepared, err := c.PrepareCall(s.method, nil, provider, signer, s.options)
				if err != nil {
					t.Fatalf("prepare %s: %v", s.method, err)
				}
				if prepared.TxHex != s.want.PreparedTxHex || prepared.Sighash != s.want.Sighash {
					t.Errorf("%s: prepared tx or sighash differs from the vector", s.method)
				}
				if _, _, err := c.FinalizeCall(prepared, nil, provider); err != nil {
					t.Fatalf("finalize %s: %v", s.method, err)
				}
			} else if _, _, err := c.Call(s.method, nil, provider, signer, s.options); err != nil {
				t.Fatalf("%s: %v", s.method, err)
			}
			if got := provider.GetBroadcastedTxs(); len(got) != i+1 || got[i] != s.want.BroadcastTxHex {
				t.Errorf("%s (prepare %v): broadcast tx differs from the vector", s.method, viaPrepare)
			}
			if got := f0448Count(c); got != s.count {
				t.Errorf("%s (prepare %v): count = %d, want %d", s.method, viaPrepare, got, s.count)
			}
		}
	}
}
