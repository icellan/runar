package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0223 -- a malformed sendrawtransaction acknowledgment must not turn into
// a successful broadcast with an empty transaction ID.
//
// broadcastTx used to ignore the result-decoding error, so a null, empty,
// non-string or otherwise unusable "result" came back as ("", nil). The
// deployment recorded ContractTxid "" and the unsettled-contract guard, which
// only looks at entries with a non-empty ContractTxid, no longer saw the
// contract even though the transaction may well be on chain.
//
// A forwarding server stands in for the node: for sendrawtransaction it
// either lets the in-process fake node accept the transaction and then
// replaces the acknowledgment with garbage (the node took the tx, the ack was
// lost), or discards the transaction and returns garbage (nothing was
// accepted).
//
// What these tests prove: with a garbage ack, broadcastTx never returns
// (empty txid, nil error); it returns the locally computed txid when the node
// confirms it holds the transaction, and an error otherwise; and handleDeal
// records the deployed contract under its local txid (never an empty ContractTxid).
// What they do not prove: behaviour against a real node's mempool/confirmation
// states (the fake node has no mempool), nor that an error return for the
// "node never confirmed" case is later reconciled, which this example does not
// do.

var garbageAcks = map[string]string{
	"null":       `null`,
	"empty":      `""`,
	"object":     `{}`,
	"wrong txid": `"deadbeef"`,
	"number":     `42`,
}

func ackMangler(t *testing.T, node *fakeNode, ack string, accept bool) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "sendrawtransaction" {
			if accept {
				if _, err := node.handle(req.Method, req.Params); err != nil {
					json.NewEncoder(w).Encode(map[string]any{"result": nil, "error": map[string]any{"code": -1, "message": err.Error()}, "id": 1})
					return
				}
			}
			w.Write([]byte(`{"result":` + ack + `,"error":null,"id":1}`))
			return
		}
		result, err := node.handle(req.Method, req.Params)
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"result": nil, "error": map[string]any{"code": -1, "message": err.Error()}, "id": 1})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": result, "error": nil, "id": 1})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)
}

func TestBroadcastTx_MalformedAck(t *testing.T) {
	for name, ack := range garbageAcks {
		t.Run(name+"/node accepted", func(t *testing.T) {
			node := newFakeNode(t)
			jar := &cookieJar{}
			jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`))
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			txHex, err := buildOpReturnTx(game.House, game.HouseUTXOs[0], []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			tx, err := transaction.NewTransactionFromHex(txHex)
			if err != nil {
				t.Fatal(err)
			}
			ackMangler(t, node, ack, true)

			txid, err := broadcastTx(txHex)
			if err != nil {
				t.Fatalf("node holds the tx, want its local txid and no error, got %v", err)
			}
			if txid != tx.TxID().String() {
				t.Fatalf("txid %q, want local %q", txid, tx.TxID().String())
			}
		})
		t.Run(name+"/node did not accept", func(t *testing.T) {
			node := newFakeNode(t)
			jar := &cookieJar{}
			jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`))
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			txHex, err := buildOpReturnTx(game.House, game.HouseUTXOs[0], []byte("x"))
			if err != nil {
				t.Fatal(err)
			}
			ackMangler(t, node, ack, false)

			txid, err := broadcastTx(txHex)
			if err == nil {
				t.Fatalf("garbage ack %s with no tx at the node returned txid %q and no error", ack, txid)
			}
			if txid != "" {
				t.Fatalf("error return carries txid %q", txid)
			}
		})
	}
}

func TestHandleDeal_MalformedAckNeverRecordsEmptyContractTxid(t *testing.T) {
	for name, ack := range garbageAcks {
		t.Run(name, func(t *testing.T) {
			node := newFakeNode(t)
			jar := &cookieJar{}
			jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`))
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			ackMangler(t, node, ack, true)

			// The node accepted every transaction and only the acks were lost,
			// so the deal must go through on the locally computed txids.
			if rec := jar.send(t, handleDeal, http.MethodPost, "/api/deal", nil); rec.Code != 200 {
				t.Fatalf("deal: %d %s", rec.Code, rec.Body.String())
			}

			game.mu.Lock()
			defer game.mu.Unlock()
			if len(game.Contracts) != 1 || game.Contracts[0].ContractTxid == "" {
				t.Fatalf("deal succeeded but recorded contracts %+v", game.Contracts)
			}
			for i, cs := range game.Contracts {
				if cs.LockingScript != "" && cs.ContractTxid == "" {
					t.Fatalf("contract %d deployed with an empty ContractTxid; the unsettled-contract guard cannot see it", i)
				}
			}
		})
	}
}
