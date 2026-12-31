package runar

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// F-1345 (CL-DOC-113): a terminal stateful method (ABI isTerminal: true) called
// WITHOUT TerminalOutputs must not re-create the contract. Before the fix the
// SDK put the unchanged contract script and its whole value back at output 0,
// so a "burn" reported success and burned nothing. Now no continuation is built
// and the contract value returns to the caller as change.
//
// Vector: conformance/sdk-call/terminal-call.json, shared by all seven SDKs and
// stamped by the TS SDK, whose MockProvider ran the scripts.
//
// Proves: Go builds the same prepared and broadcast bytes as TS, clears the
// tracked UTXO, refuses options that describe a continuation, refuses a spend
// whose value cannot pay the fee, and leaves an artifact without the flag on
// its old path. Does not prove acceptance by a node.

type f1345Case struct{ PreparedTxHex, Sighash, BroadcastTxHex string }

type f1345Vector struct {
	Artifact     RunarArtifact `json:"artifact"`
	PrivKeyHex   string        `json:"privKeyHex"`
	ContractUtxo UTXO          `json:"contractUtxo"`
	FundingUtxo  UTXO          `json:"fundingUtxo"`
	Funded       f1345Case     `json:"funded"`
	Unfunded     f1345Case     `json:"unfunded"`
}

const f1345P2PKH = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"

func f1345Load(t *testing.T) f1345Vector {
	t.Helper()
	raw, err := os.ReadFile("../../conformance/sdk-call/terminal-call.json")
	if err != nil {
		t.Fatal(err)
	}
	var v f1345Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func f1345Setup(t *testing.T, satoshis int64, funded, keepFlag bool) (*RunarContract, *MockProvider, *LocalSigner, string) {
	t.Helper()
	base := f1345Load(t)
	for i := range base.Artifact.ABI.Methods {
		if m := &base.Artifact.ABI.Methods[i]; m.Name == "burn" && !keepFlag {
			m.IsTerminal = nil
		}
	}
	signer, err := NewLocalSigner(base.PrivKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := signer.GetAddress()
	if err != nil {
		t.Fatal(err)
	}
	utxo := base.ContractUtxo
	utxo.Satoshis = satoshis
	provider := NewMockProvider("testnet")
	provider.AddContractUtxo("x", &utxo)
	if funded {
		provider.AddUtxo(addr, base.FundingUtxo)
	}
	contract, err := FromUtxo(&base.Artifact, utxo)
	if err != nil {
		t.Fatal(err)
	}
	return contract, provider, signer, utxo.Script
}

func TestF1345_MatchesSharedVectorAndClearsUtxo(t *testing.T) {
	v := f1345Load(t)
	for name, want := range map[string]f1345Case{"funded": v.Funded, "unfunded": v.Unfunded} {
		t.Run(name, func(t *testing.T) {
			c, p, s, _ := f1345Setup(t, 10_000, name == "funded", true)
			prepared, err := c.PrepareCall("burn", []interface{}{nil}, p, s, nil)
			if err != nil {
				t.Fatal(err)
			}
			if prepared.TxHex != want.PreparedTxHex || prepared.Sighash != want.Sighash {
				t.Errorf("prepared tx differs from the vector:\n got %s\nwant %s", prepared.TxHex, want.PreparedTxHex)
			}

			c, p, s, _ = f1345Setup(t, 10_000, name == "funded", true)
			if _, _, err := c.Call("burn", []interface{}{nil}, p, s, nil); err != nil {
				t.Fatal(err)
			}
			if got := p.GetBroadcastedTxs(); len(got) != 1 || want.BroadcastTxHex == "" || got[0] != want.BroadcastTxHex {
				t.Errorf("broadcast tx differs from the vector")
			}
			if c.GetCurrentUtxo() != nil {
				t.Errorf("a burned contract must not be tracked")
			}
		})
	}
}

func TestF1345_UnfundedBurnReturnsContractValue(t *testing.T) {
	c, p, s, _ := f1345Setup(t, 10_000, false, true)
	_, tx, err := c.Call("burn", []interface{}{nil}, p, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tx.Outputs) != 1 || tx.Outputs[0].Script != f1345P2PKH {
		t.Fatalf("want one P2PKH change output, got %+v", tx.Outputs)
	}
	if fee := 10_000 - tx.Outputs[0].Satoshis; fee <= 0 || fee >= 1_000 {
		t.Errorf("unexpected fee %d", fee)
	}
	if c.GetCurrentUtxo() != nil {
		t.Errorf("a burned contract must not be tracked")
	}
}

func TestF1345_RefusesWhenValueCannotPayFee(t *testing.T) {
	c, p, s, _ := f1345Setup(t, 1, false, true)
	_, _, err := c.Call("burn", []interface{}{nil}, p, s, nil)
	if err == nil || !strings.Contains(err.Error(), "insufficient funds") {
		t.Fatalf("want an insufficient-funds refusal, got %v", err)
	}
	if n := len(p.GetBroadcastedTxs()); n != 0 {
		t.Errorf("%d transactions broadcast", n)
	}
	if c.GetCurrentUtxo() == nil {
		t.Errorf("the unspent contract must stay tracked")
	}
}

func TestF1345_RefusesContinuationOptions(t *testing.T) {
	state := map[string]interface{}{"data": "aabbcc"}
	cases := map[string]CallOptions{
		"CallOptions.Outputs":  {Outputs: []OutputSpec{{Satoshis: 1, State: state}}},
		"CallOptions.NewState": {NewState: state},
		"CallOptions.Satoshis": {Satoshis: 7_000},
	}
	for name, opts := range cases {
		for _, terminal := range []bool{false, true} {
			c, p, s, _ := f1345Setup(t, 10_000, true, true)
			o := opts
			if terminal {
				o.TerminalOutputs = []TerminalOutput{{ScriptHex: f1345P2PKH, Satoshis: 9_000}}
			}
			_, _, err := c.Call("burn", []interface{}{nil}, p, s, &o)
			if err == nil || !strings.Contains(err.Error(), "'burn' is terminal") || !strings.Contains(err.Error(), name) {
				t.Errorf("%s (terminalOutputs=%v): want a refusal, got %v", name, terminal, err)
			}
			if n := len(p.GetBroadcastedTxs()); n != 0 {
				t.Errorf("%s: %d transactions broadcast", name, n)
			}
		}
	}
}

func TestF1345_ControlWithoutFlagKeepsContinuation(t *testing.T) {
	c, p, s, lock := f1345Setup(t, 10_000, true, false)
	_, tx, err := c.Call("burn", []interface{}{nil}, p, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Outputs[0].Script != lock || tx.Outputs[0].Satoshis != 10_000 || c.GetCurrentUtxo() == nil {
		t.Errorf("the continuation must still be built, got %+v", tx.Outputs[0].Satoshis)
	}
}
