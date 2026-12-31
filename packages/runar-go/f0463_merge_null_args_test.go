package runar

import (
	"encoding/json"
	"os"
	"testing"
)

// F-0463: nil in AdditionalContractInputArgs. The SDK signs a Sig slot for each
// contract input and takes a nil PubKey from the signer, not from another param.
//
// Vector: conformance/sdk-call/merge-null-args.json, shared by all seven SDKs
// and stamped by the TS SDK, whose MockProvider ran the scripts.
//
// Proves: Go builds the same prepared and broadcast bytes as TS, through Call
// and through PrepareCall + FinalizeCall. Does not prove acceptance by a node,
// nor a nil per-input Sig in a slot the primary args set.
func TestF0463_MatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-call/merge-null-args.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Artifact                                          RunarArtifact `json:"artifact"`
		PrivKeyHex, Method                                string
		ContractUtxo, ExtraContractUtxo, FundingUtxo      UTXO
		Args, ExtraArgs                                   []interface{}
		PreparedTxHex, Sighash, Signature, BroadcastTxHex string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.BroadcastTxHex == "" || len(v.ExtraArgs) != 3 {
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
	setup := func() (*RunarContract, *MockProvider, *CallOptions) {
		primary, extra := v.ContractUtxo, v.ExtraContractUtxo
		provider := NewMockProvider("testnet")
		provider.AddContractUtxo("primary", &primary)
		provider.AddContractUtxo("extra", &extra)
		provider.AddUtxo(addr, v.FundingUtxo)
		contract, err := FromUtxo(&v.Artifact, primary)
		if err != nil {
			t.Fatal(err)
		}
		return contract, provider, &CallOptions{
			AdditionalContractInputs:    []*UTXO{&extra},
			AdditionalContractInputArgs: [][]interface{}{v.ExtraArgs},
			NewState:                    map[string]interface{}{"count": int64(1)},
		}
	}
	check := func(via string, p *MockProvider) {
		if got := p.GetBroadcastedTxs(); len(got) != 1 || got[0] != v.BroadcastTxHex {
			t.Errorf("%s: broadcast tx differs from the vector:\n got %v\nwant %s", via, got, v.BroadcastTxHex)
		}
	}

	c, p, opts := setup()
	if _, _, err := c.Call(v.Method, v.Args, p, signer, opts); err != nil {
		t.Fatal(err)
	}
	check("Call", p)

	c, p, opts = setup()
	prepared, err := c.PrepareCall(v.Method, v.Args, p, signer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.TxHex != v.PreparedTxHex {
		t.Errorf("prepared tx differs from the vector:\n got %s\nwant %s", prepared.TxHex, v.PreparedTxHex)
	}
	if prepared.Sighash != v.Sighash {
		t.Errorf("sighash differs from the vector: got %s want %s", prepared.Sighash, v.Sighash)
	}
	if _, _, err := c.FinalizeCall(prepared, map[int]string{1: v.Signature}, p); err != nil {
		t.Fatal(err)
	}
	check("FinalizeCall", p)
}
