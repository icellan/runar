package runar

// F-0198: the WhatsOnChain and RPC providers returned ordinal and token outputs
// from GetUtxos, and Deploy and Call spent them as fee inputs.
//
// Proves: over the shared vector (conformance/sdk-woc/funding-script-vectors.json)
// both providers return only the bare P2PKH outputs. The effect on Deploy is
// shown by packages/runar-sdk/src/__tests__/f0198-funding-listing-scripts.test.ts.
// Does not prove: anything about an ordinal in a bare P2PKH output.

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestF0198_FundingListingsHoldBareP2PKHOnly(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-woc/funding-script-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Address     string            `json:"address"`
		UnspentBody string            `json:"unspentBody"`
		RawTxHex    map[string]string `json:"rawTxHex"`
		ListUnspent []interface{}     `json:"listunspent"`
		Expected    []UTXO            `json:"expected"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Expected) == 0 || len(v.Expected) >= len(v.ListUnspent) {
		t.Fatalf("vector keeps %d of %d outputs", len(v.Expected), len(v.ListUnspent))
	}

	woc, wocServer := newTestWoCProvider(wocF040Handler(v.Address, v.UnspentBody, v.RawTxHex))
	defer wocServer.Close()
	rpc, rpcServer := newTestRPCProvider(t, map[string]func([]interface{}) (interface{}, *rpcErrorObj){
		"listunspent": func([]interface{}) (interface{}, *rpcErrorObj) { return v.ListUnspent, nil },
	})
	defer rpcServer.Close()

	for name, p := range map[string]interface {
		GetUtxos(string) ([]UTXO, error)
	}{"WhatsOnChainProvider": woc, "RPCProvider": rpc} {
		got, err := p.GetUtxos(v.Address)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if !reflect.DeepEqual(got, v.Expected) {
			t.Errorf("%s: got %+v, want %+v", name, got, v.Expected)
		}
	}
}
