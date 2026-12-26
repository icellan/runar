package helpers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F-1960: SendToAddress must read the chain itself, not rely on TestMain
// having called EnsureRegtest. A stub node on 127.0.0.1 answers, so no live
// node is needed. This proves the guard's decision from getblockchaininfo; it
// does not prove anything about a real node's reply.
func TestSendToAddressChecksChain(t *testing.T) {
	for _, tc := range []struct {
		chain string
		send  bool
	}{{"main", false}, {"test", false}, {"", false}, {"regtest", true}} {
		t.Run("chain="+tc.chain, func(t *testing.T) {
			var seen []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req rpcRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				seen = append(seen, req.Method)
				var result interface{} = "txid"
				if req.Method == "getblockchaininfo" {
					result = map[string]string{"chain": tc.chain}
				}
				_ = json.NewEncoder(w).Encode(map[string]interface{}{"result": result, "error": nil})
			}))
			defer srv.Close()
			t.Setenv("RPC_URL", srv.URL)

			_, err := SendToAddress("mxyz", 1.0)
			sent := strings.Contains(strings.Join(seen, ","), "sendtoaddress")
			if sent != tc.send || (err == nil) != tc.send {
				t.Fatalf("sent=%v err=%v calls=%v, want send=%v", sent, err, seen, tc.send)
			}
		})
	}
}
