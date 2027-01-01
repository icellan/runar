package runar

import (
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strconv"
	"testing"
)

// f0901NoLookup cannot return a broadcast tx, so the SDK describes it itself.
type f0901NoLookup struct{ *f0204Provider }

func (f0901NoLookup) GetTransaction(string) (*TransactionData, error) {
	return nil, errors.New("no lookup")
}

// F-0901: the spend of an `@bindingVariant all` method is built with nVersion 2,
// every other spend with nVersion 1.
//
// Vector: conformance/sdk-call/binding-variant-spend.json, shared by all seven
// SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
//
// Proves: Go builds the same prepared tx and broadcast tx as TS, through Call
// and through PrepareCall + FinalizeCall, and go-sdk's interpreter accepts it
// in the MockProvider. Does not prove acceptance by a node.
func TestF0901_MatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-call/binding-variant-spend.json")
	if err != nil {
		t.Fatal(err)
	}
	var v f0262Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 9 {
		t.Fatalf("want 9 cases, got %d", len(v.Cases))
	}
	for name, want := range v.Cases {
		t.Run(name, func(t *testing.T) {
			setup := func() (*RunarContract, *f0204Provider, *LocalSigner) {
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
				provider := &f0204Provider{MockProvider: NewMockProvider("testnet")}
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
			broadcast := func(via string, p *f0204Provider, err error) {
				if err != nil {
					t.Fatalf("%s: %v", via, err)
				}
				if len(p.seen) != 1 || p.seen[0] != want.BroadcastTxHex {
					t.Errorf("%s: broadcast tx differs from the vector:\n got %v\nwant %s", via, p.seen, want.BroadcastTxHex)
				}
			}

			c, p, s := setup()
			_, _, callErr := c.Call(want.Method, args, p, s, opts)
			broadcast("Call", p, callErr)

			c, p, s = setup()
			prepared, err := c.PrepareCall(want.Method, args, p, s, opts)
			if err != nil {
				t.Fatal(err)
			}
			if prepared.TxHex != want.PreparedTxHex {
				t.Errorf("prepared tx differs from the vector:\n got %s\nwant %s", prepared.TxHex, want.PreparedTxHex)
			}
			signatures := map[int]string{}
			for _, i := range prepared.SigIndices {
				signatures[i] = want.Signature
			}
			_, tx, finalErr := c.FinalizeCall(prepared, signatures, f0901NoLookup{p})
			broadcast("FinalizeCall", p, finalErr)
			if version := want.BroadcastTxHex[1:2]; strconv.Itoa(tx.Version) != version {
				t.Errorf("the returned tx has version %d, want %s", tx.Version, version)
			}
		})
	}
}
