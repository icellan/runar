package runar

import (
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

// F-0262: a method of a contract WITHOUT mutable state whose ABI carries a
// SigHashPreimage param. The SDK, not the caller, fills it, and pushes the
// method selector after it.
//
// Vector: conformance/sdk-call/preimage-param-call.json, shared by all seven
// SDKs and stamped by the TS SDK, whose MockProvider ran the scripts.
//
// Proves: Go builds the same prepared and broadcast bytes as TS, through Call
// and through PrepareCall + FinalizeCall, and clears the tracked UTXO. Does not
// prove acceptance by a node.

type f0262Case struct {
	Contract        string `json:"contract"`
	Method          string `json:"method"`
	Args            []*int `json:"args"`
	TerminalOutputs []struct {
		ScriptHex string `json:"scriptHex"`
		Satoshis  int64  `json:"satoshis"`
	} `json:"terminalOutputs"`
	Funded                                            bool
	PreparedTxHex, Sighash, Signature, BroadcastTxHex string
}

type f0262Vector struct {
	PrivKeyHex  string `json:"privKeyHex"`
	FundingUtxo UTXO   `json:"fundingUtxo"`
	Contracts   map[string]struct {
		Artifact     RunarArtifact `json:"artifact"`
		ContractUtxo UTXO          `json:"contractUtxo"`
	} `json:"contracts"`
	Cases map[string]f0262Case `json:"cases"`
}

func TestF0262_MatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-call/preimage-param-call.json")
	if err != nil {
		t.Fatal(err)
	}
	var v f0262Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 3 {
		t.Fatalf("want 3 cases, got %d", len(v.Cases))
	}
	for name, want := range v.Cases {
		t.Run(name, func(t *testing.T) {
			setup := func() (*RunarContract, *MockProvider, *LocalSigner) {
				signer, err := NewLocalSigner(v.PrivKeyHex)
				if err != nil {
					t.Fatal(err)
				}
				addr, err := signer.GetAddress()
				if err != nil {
					t.Fatal(err)
				}
				entry := v.Contracts[want.Contract]
				utxo := entry.ContractUtxo
				provider := NewMockProvider("testnet")
				provider.AddContractUtxo("x", &utxo)
				if want.Funded {
					provider.AddUtxo(addr, v.FundingUtxo)
				}
				contract, err := FromUtxo(&entry.Artifact, utxo)
				if err != nil {
					t.Fatal(err)
				}
				return contract, provider, signer
			}
			var args []interface{}
			for _, a := range want.Args {
				if a == nil {
					args = append(args, nil)
				} else {
					args = append(args, big.NewInt(int64(*a)))
				}
			}
			var opts *CallOptions
			for _, o := range want.TerminalOutputs {
				if opts == nil {
					opts = &CallOptions{}
				}
				opts.TerminalOutputs = append(opts.TerminalOutputs, TerminalOutput{ScriptHex: o.ScriptHex, Satoshis: o.Satoshis})
			}
			check := func(via string, c *RunarContract, p *MockProvider) {
				if got := p.GetBroadcastedTxs(); len(got) != 1 || want.BroadcastTxHex == "" || got[0] != want.BroadcastTxHex {
					t.Errorf("%s: broadcast tx differs from the vector:\n got %v\nwant %s", via, got, want.BroadcastTxHex)
				}
				if c.GetCurrentUtxo() != nil {
					t.Errorf("%s: a spent contract must not be tracked", via)
				}
			}

			c, p, s := setup()
			if _, _, err := c.Call(want.Method, args, p, s, opts); err != nil {
				t.Fatal(err)
			}
			check("Call", c, p)

			c, p, s = setup()
			prepared, err := c.PrepareCall(want.Method, args, p, s, opts)
			if err != nil {
				t.Fatal(err)
			}
			if prepared.TxHex != want.PreparedTxHex {
				t.Errorf("prepared tx differs from the vector:\n got %s\nwant %s", prepared.TxHex, want.PreparedTxHex)
			}
			// covenantSpend: Sighash is not the digest CovenantVault checks,
			// see the vector's notes.
			if name != "covenantSpend" && prepared.Sighash != want.Sighash {
				t.Errorf("sighash differs from the vector: got %s want %s", prepared.Sighash, want.Sighash)
			}
			if _, _, err := c.FinalizeCall(prepared, map[int]string{0: want.Signature}, p); err != nil {
				t.Fatal(err)
			}
			check("FinalizeCall", c, p)
		})
	}
}
