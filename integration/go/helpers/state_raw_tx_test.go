package helpers

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

// ReadOnChainState must work on a node whose verbose getrawtransaction cannot
// decode the state section. The stub answers as Teranode v0.13.2 does: an error
// for verbose, the serialized transaction for verbose=0. This does not prove
// anything about a live node.
func TestReadOnChainState_ReadsRawTransaction(t *testing.T) {
	// OP_RETURN, count = 1 as 8 little-endian bytes, then a byte 0x44 that a
	// script parser takes for a 68-byte push.
	stateful := "516a" + "0100000000000000" + "44" + strings.Repeat("00", 31)
	// 70,000 bytes before OP_RETURN: the script length is a 5-byte varint.
	large := strings.Repeat("51", 70_000) + stateful
	artifact := &runar.RunarArtifact{StateFields: []runar.StateField{
		{Name: "count", Type: "bigint", Index: 0},
		{Name: "_spentOutpointHash", Type: "Sha256", Index: 1},
	}}

	out := func(script string) string {
		n := len(script) / 2
		return "e803000000000000" + fmt.Sprintf("fe%02x%02x%02x%02x", byte(n), byte(n>>8), byte(n>>16), byte(n>>24)) + script
	}
	rawTx := "01000000" + "01" + strings.Repeat("11", 32) + "00000000" + "00" + "ffffffff" +
		"03" + out("51") + out(stateful) + out(large) + "00000000"
	if _, err := hex.DecodeString(rawTx); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "getrawtransaction" && len(req.Params) == 2 && req.Params[1] == float64(0) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": rawTx, "error": nil})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": nil, "error": map[string]interface{}{
			"code": -32603, "message": "Error extracting script addresses"}})
	}))
	defer srv.Close()
	t.Setenv("RPC_URL", srv.URL)

	for _, nodeType := range []string{"svnode", "teranode"} {
		t.Setenv("NODE_TYPE", nodeType)
		for _, index := range []int{1, 2} {
			state, err := ReadOnChainState(artifact, "ab", index)
			if err != nil {
				t.Fatalf("%s output %d: %v", nodeType, index, err)
			}
			if got := asBigInt(state["count"]); got.Cmp(big.NewInt(1)) != 0 {
				t.Errorf("%s output %d: count = %v, want 1", nodeType, index, state["count"])
			}
		}
		// Output 0 carries no state; outputs 3 and -1 do not exist.
		for _, index := range []int{0, 3, -1} {
			if state, err := ReadOnChainState(artifact, "ab", index); err == nil {
				t.Errorf("%s output %d: want an error, got %v", nodeType, index, state)
			}
		}
	}
}
