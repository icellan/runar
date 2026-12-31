package runar

// FinalizeCall takes an empty signature, or strict DER (BIP66) followed by one
// sighash-type byte, and refuses everything else. The verdicts are the
// cross-SDK vectors in conformance/sdk-der/finalize-vectors.json, which the
// TypeScript suite compares with @bsv/sdk Spend.
//
// Proves: the verdict on every vector; a refused signature broadcasts nothing
// and leaves the PreparedCall usable. Does not prove anything about the curve
// arithmetic, a high S or the sighash type.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestFinalizeCall_StrictDER(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-der/finalize-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			ID  string `json:"id"`
			Sig string `json:"sig"`
			OK  bool   `json:"ok"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	good := f.Vectors[0].Sig
	artifact := makeArtifact("51", ABI{
		Constructor: ABIConstructor{Params: []ABIParam{}},
		Methods: []ABIMethod{{Name: "spend", IsPublic: true, Params: []ABIParam{
			{Name: "a", Type: "Sig"}, {Name: "b", Type: "Sig"},
		}}},
	})
	for _, v := range f.Vectors {
		t.Run(v.ID, func(t *testing.T) {
			signer := NewMockSigner("", "")
			address, _ := signer.GetAddress()
			mock := NewMockProvider("testnet")
			mock.AddUtxo(address, UTXO{Txid: strings.Repeat("bb", 32), Satoshis: 500000, Script: BuildP2PKHScript(address)})
			provider := &ackAnythingProvider{inner: mock}
			c := NewRunarContract(artifact, nil)
			if _, _, err := c.Deploy(provider, signer, DeployOptions{Satoshis: 50000}); err != nil {
				t.Fatal(err)
			}
			prepared, err := c.PrepareCall("spend", []interface{}{nil, nil}, provider, signer, nil)
			if err != nil {
				t.Fatal(err)
			}
			before := len(provider.broadcastedTx)
			_, _, err = c.FinalizeCall(prepared, map[int]string{0: good, 1: v.Sig}, provider)
			if v.OK {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), "signature for argument 1") || !strings.Contains(err.Error(), "strict DER") {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(provider.broadcastedTx) != before {
				t.Fatal("a refused signature was broadcast")
			}
			if _, _, err := c.FinalizeCall(prepared, map[int]string{0: good, 1: good}, provider); err != nil {
				t.Fatalf("the PreparedCall is not usable after a refusal: %v", err)
			}
		})
	}
}
