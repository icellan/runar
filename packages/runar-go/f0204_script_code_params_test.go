package runar

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// f0204Provider notes every tx handed to Broadcast, then lets the validating
// MockProvider decide.
type f0204Provider struct {
	*MockProvider
	seen []string
}

func (p *f0204Provider) Broadcast(tx *transaction.Transaction) (string, error) {
	p.seen = append(p.seen, tx.Hex())
	return p.MockProvider.Broadcast(tx)
}

// f0204Part is the digest and signature over one part of the locking script.
type f0204Part struct{ Sighash, Signature string }

// f0204Sig is the digest and signature for the Sig at one arg index.
type f0204Sig struct {
	f0204Part
	Arg int
}

// F-0204 / F-0250: the artifact's ScriptCodeParams says which part of the
// locking script each Sig and SigHashPreimage param is checked against.
//
// Vector: conformance/sdk-call/script-code-params.json, shared by all seven
// SDKs and stamped by the TS SDK; @bsv/sdk Spend accepts every input.
//
// Proves: Go builds the same prepared tx, sighash and broadcast tx as TS,
// through Call and through PrepareCall + FinalizeCall; refuses with the same
// text, broadcasting nothing, when no single digest covers the params; still
// returns the old sighash for an artifact without the field; and behaves as
// before the field for a method whose script part depends on the branch taken.
// With Sigs on exclusive paths that cover different parts, Call signs each over
// its own part and PrepareCall returns the digest from before the field.
//
// go-sdk v1.2.21's interpreter treats an OP_CODESEPARATOR at byte 0 as absent
// (thread.subScript tests lastCodeSep > 0), so the MockProvider refuses the
// spends of contracts that start with one. Those are asserted as refused with
// the same bytes @bsv/sdk Spend accepts; drop that branch when go-sdk is fixed.
// Does not prove acceptance by a node.
func TestF0204_MatchesSharedVector(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-call/script-code-params.json")
	if err != nil {
		t.Fatal(err)
	}
	type vectorCase struct {
		f0262Case
		Args           []interface{} `json:"args"`
		Refused        string        `json:"refused"`
		LegacySighash  string        `json:"legacySighash"`
		Accepted       string        `json:"accepted"`
		WholeScript    f0204Part     `json:"wholeScript"`
		AfterSeparator f0204Part     `json:"afterSeparator"`
		PerSig         []f0204Sig    `json:"perSig"`
	}
	var v struct {
		f0262Vector
		Cases map[string]vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) != 38 {
		t.Fatalf("want 38 cases, got %d", len(v.Cases))
	}
	for name, want := range v.Cases {
		t.Run(name, func(t *testing.T) {
			setup := func(withField bool) (*RunarContract, *f0204Provider, *LocalSigner) {
				signer, err := NewLocalSigner(v.PrivKeyHex)
				if err != nil {
					t.Fatal(err)
				}
				addr, err := signer.GetAddress()
				if err != nil {
					t.Fatal(err)
				}
				entry := v.Contracts[want.Contract]
				if !withField {
					entry.Artifact.ScriptCodeParams, entry.Artifact.ScriptCodePaths = nil, nil
				}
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
				if n, ok := a.(float64); ok {
					a = big.NewInt(int64(n))
				}
				args = append(args, a)
			}
			var opts *CallOptions
			for _, o := range want.TerminalOutputs {
				if opts == nil {
					opts = &CallOptions{}
				}
				opts.TerminalOutputs = append(opts.TerminalOutputs, TerminalOutput{ScriptHex: o.ScriptHex, Satoshis: o.Satoshis})
			}

			c, p, s := setup(true)
			_, _, callErr := c.Call(want.Method, args, p, s, opts)
			prep, prepP, prepS := setup(true)
			prepared, prepErr := prep.PrepareCall(want.Method, args, prepP, prepS, opts)

			if want.Refused != "" {
				for via, got := range map[string]error{"Call": callErr, "PrepareCall": prepErr} {
					if got == nil || got.Error() != want.Refused {
						t.Errorf("%s: want refusal %q, got %v", via, want.Refused, got)
					}
				}
				if n := len(p.seen) + len(prepP.seen); n != 0 {
					t.Errorf("%d txs broadcast by a refused call", n)
				}
				if name == "bothSides" { // signatures passed by the caller need no single digest
					c, p, s := setup(true)
					sig := "30" + strings.Repeat("00", 71)
					if _, err := c.PrepareCall(want.Method, []interface{}{sig, sig, nil}, p, s, opts); err != nil {
						t.Errorf("explicit signatures: %v", err)
					}
				}
				return
			}
			if prepErr != nil {
				t.Fatal(prepErr)
			}
			if want.Accepted != "" {
				// Call signs the whole script, PrepareCall the part after the separator.
				if want.Accepted == "wholeScript" {
					if callErr != nil || len(p.seen) != 1 || p.seen[0] != want.BroadcastTxHex {
						t.Errorf("Call: %v, broadcast %v, want %s", callErr, p.seen, want.BroadcastTxHex)
					}
				} else if callErr == nil {
					t.Error("Call: the script accepted a signature over the whole script")
				}
				if prepared.Sighash != want.AfterSeparator.Sighash {
					t.Errorf("sighash %s, want %s", prepared.Sighash, want.AfterSeparator.Sighash)
				}
				right := want.WholeScript
				if want.Accepted == "afterSeparator" {
					right = want.AfterSeparator
				}
				want.Sighash, want.Signature = prepared.Sighash, right.Signature
			}
			separatorAtZero := strings.HasPrefix(v.Contracts[want.Contract].ContractUtxo.Script, "ab")
			broadcast := func(via string, p *f0204Provider, err error) {
				if separatorAtZero {
					if err == nil || !strings.Contains(err.Error(), "OP_CHECKSIGVERIFY failed") {
						t.Errorf("%s: want the go-sdk separator-at-0 refusal, got %v", via, err)
					}
				} else if err != nil {
					t.Fatalf("%s: %v", via, err)
				}
				if got := p.seen; len(got) != 1 || want.BroadcastTxHex == "" || got[0] != want.BroadcastTxHex {
					t.Errorf("%s: broadcast tx differs from the vector:\n got %v\nwant %s", via, got, want.BroadcastTxHex)
				}
			}
			if want.Accepted == "" {
				broadcast("Call", p, callErr)
			}
			if prepared.TxHex != want.PreparedTxHex {
				t.Errorf("prepared tx differs from the vector:\n got %s\nwant %s", prepared.TxHex, want.PreparedTxHex)
			}
			if prepared.Sighash != want.Sighash && len(prepared.SigIndices) > 0 {
				t.Errorf("sighash differs from the vector: got %s want %s", prepared.Sighash, want.Sighash)
			}
			signatures := map[int]string{}
			for _, i := range prepared.SigIndices {
				signatures[i] = want.Signature
			}
			for _, p := range want.PerSig {
				signatures[p.Arg] = p.Signature
			}
			if len(want.PerSig) > 0 && len(want.PerSig) != len(prepared.SigIndices) {
				t.Errorf("signed args %v, want %v", prepared.SigIndices, want.PerSig)
			}
			_, _, finalErr := prep.FinalizeCall(prepared, signatures, prepP)
			broadcast("FinalizeCall", prepP, finalErr)

			if want.LegacySighash != "" {
				old, oldP, oldS := setup(false)
				got, err := old.PrepareCall(want.Method, args, oldP, oldS, opts)
				if err != nil {
					t.Fatal(err)
				}
				if got.Sighash != want.LegacySighash {
					t.Errorf("artifact without the field: sighash %s, want %s", got.Sighash, want.LegacySighash)
				}
				if strings.HasPrefix(name, "sigFirst") {
					// The spend that worked before the field still goes out as it was.
					old, oldP, oldS := setup(false)
					if _, _, err := old.Call(want.Method, args, oldP, oldS, opts); err != nil {
						t.Fatal(err)
					}
					if len(oldP.seen) != 1 || oldP.seen[0] != want.BroadcastTxHex {
						t.Errorf("artifact without the field: call broadcast %v", oldP.seen)
					}
				}
			}
		})
	}
}
