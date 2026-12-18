package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
)

// F-0751 (CX-BUG-113): handleInit replaced game.Alice/Bob, the addresses and
// pubkeys, cleared the history and log and set phase "funding" BEFORE funding
// and lookup succeeded, while UTXOs, balances and Inited were updated later on
// separate success paths. A failure part-way (here: the node refuses the
// second funding payment) left the NEW addresses paired with the OLD balances
// and outpoints, and a retry minted a third wallet pair, so the payment
// already made to the discarded Alice key lost its only in-app owner.
//
// What these tests prove, against a stub node that pays the first
// sendtoaddress and refuses the second: after a failed re-init of a ready game
// the public state is still entirely the OLD wallet (address, pubkey, balance,
// phase, inited) and the private outpoints still pay the old key; and a retry
// reuses the replacement wallet already funded instead of creating another and
// does not pay it a second time.
// What they do not prove: anything on a real node (stub only), or the
// reconciliation of a funding payment whose reply was lost (the txid is then
// unknown to the app, as before).

type initNode struct {
	mu      sync.Mutex
	failNth int // 1-based sendtoaddress call that is refused; 0 never
	sends   []string
	byTxid  map[string]string // txid -> address
}

func newInitNode(t *testing.T, failNth int) *initNode {
	t.Helper()
	n := &initNode{failNth: failNth, byTxid: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(n.serve))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)
	return n
}

func (n *initNode) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	n.mu.Lock()
	defer n.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "sendtoaddress":
		var addr string
		_ = json.Unmarshal(req.Params[0], &addr)
		n.sends = append(n.sends, addr)
		if n.failNth == len(n.sends) {
			w.Write([]byte(`{"result":null,"error":{"code":-6,"message":"stub node refused"},"id":1}`))
			return
		}
		txid := fmt.Sprintf("%064x", len(n.sends)+1000)
		n.byTxid[txid] = addr
		w.Write([]byte(`{"result":"` + txid + `","error":null,"id":1}`))
	case "generate":
		w.Write([]byte(`{"result":[],"error":null,"id":1}`))
	case "getrawtransaction":
		var txid string
		_ = json.Unmarshal(req.Params[0], &txid)
		addr, ok := n.byTxid[txid]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte(`{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":1}`))
			return
		}
		a, _ := script.NewAddressFromString(addr)
		lock, _ := p2pkh.Lock(a)
		w.Write([]byte(`{"result":{"vout":[{"value":10.0,"n":0,"scriptPubKey":{"hex":"` + lock.String() + `"}}]},"error":null,"id":1}`))
	default:
		w.Write([]byte(`{"result":null,"error":{"code":-32601,"message":"unknown"},"id":1}`))
	}
}

func (n *initNode) sentTo(addr string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	c := 0
	for _, a := range n.sends {
		if a == addr {
			c++
		}
	}
	return c
}

// readyGame is a session already initialised with wallet "old" and a tracked
// output of 7,777,777 sats per wallet.
func readyGame(t *testing.T, jar *cookieJar) *GameState {
	t.Helper()
	game := sessionAt(t, jar, "ready")
	game.mu.Lock()
	game.AliceAddr, game.BobAddr = game.Alice.Address, game.Bob.Address
	game.AliceUTXO = &UTXO{Txid: strings.Repeat("11", 32), Vout: 3, Satoshis: 7_777_777, Script: game.Alice.P2PKH}
	game.BobUTXO = &UTXO{Txid: strings.Repeat("22", 32), Vout: 4, Satoshis: 7_777_777, Script: game.Bob.P2PKH}
	game.Alice.Balance, game.Bob.Balance = 7_777_777, 7_777_777
	game.AliceBalance, game.BobBalance = 7_777_777, 7_777_777
	game.mu.Unlock()
	return game
}

func TestF0751_FailedReinitKeepsTheOldGameCoherent(t *testing.T) {
	isolateSessions(t)
	node := newInitNode(t, 2) // Alice's payment goes through, Bob's is refused
	jar := &cookieJar{}
	game := readyGame(t, jar)
	oldAlice, oldBob := game.Alice, game.Bob

	rec := jar.send(t, handleInit, http.MethodPost, "/api/init", []byte(`{}`))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("want 500 from the failed replacement funding, got %d %s", rec.Code, rec.Body.String())
	}
	if len(node.sends) != 2 {
		t.Fatalf("test setup: want 2 funding attempts, got %d", len(node.sends))
	}

	st := jar.state(t)
	if st["aliceAddr"] != oldAlice.Address || st["bobAddr"] != oldBob.Address {
		t.Errorf("public addresses changed by a failed re-init: alice=%v bob=%v (old %s / %s)",
			st["aliceAddr"], st["bobAddr"], oldAlice.Address, oldBob.Address)
	}
	if st["alicePubKey"] != oldAlice.PubKeyHex || st["bobPubKey"] != oldBob.PubKeyHex {
		t.Errorf("public pubkeys changed by a failed re-init")
	}
	if st["aliceBalance"] != float64(7_777_777) || st["bobBalance"] != float64(7_777_777) {
		t.Errorf("balances = %v / %v, want the old 7777777", st["aliceBalance"], st["bobBalance"])
	}
	if st["phase"] != "ready" || st["inited"] != true {
		t.Errorf("phase=%v inited=%v, want the old game still ready", st["phase"], st["inited"])
	}

	game.mu.Lock()
	defer game.mu.Unlock()
	if game.Alice != oldAlice || game.Bob != oldBob {
		t.Errorf("failed re-init replaced the live wallets")
	}
	if game.AliceUTXO.Script != game.Alice.P2PKH || game.BobUTXO.Script != game.Bob.P2PKH {
		t.Errorf("tracked outpoints no longer pay the wallets that own them")
	}
	if game.AliceAddr != game.Alice.Address || game.BobAddr != game.Bob.Address {
		t.Errorf("public addresses do not match the wallets that hold the keys")
	}
}

func TestF0751_RetryReusesTheAlreadyFundedReplacementWallet(t *testing.T) {
	isolateSessions(t)
	node := newInitNode(t, 2)
	jar := &cookieJar{}
	game := readyGame(t, jar)

	if rec := jar.send(t, handleInit, http.MethodPost, "/api/init", []byte(`{}`)); rec.Code != http.StatusInternalServerError {
		t.Fatalf("want 500 from the failed replacement funding, got %d %s", rec.Code, rec.Body.String())
	}
	firstAlice := node.sends[0]

	node.mu.Lock()
	node.failNth = 0
	node.mu.Unlock()
	rec := jar.send(t, handleInit, http.MethodPost, "/api/init", []byte(`{}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("retry failed: %d %s", rec.Code, rec.Body.String())
	}

	game.mu.Lock()
	defer game.mu.Unlock()
	if game.Alice.Address != firstAlice {
		t.Errorf("retry created another Alice (%s); the wallet paid on the first attempt (%s) lost its owner",
			game.Alice.Address, firstAlice)
	}
	if n := node.sentTo(firstAlice); n != 1 {
		t.Errorf("replacement Alice was paid %d times, want exactly 1", n)
	}
	if game.AliceAddr != game.Alice.Address || game.BobAddr != game.Bob.Address ||
		game.AliceUTXO.Script != game.Alice.P2PKH || game.BobUTXO.Script != game.Bob.P2PKH ||
		game.AliceBalance != int64(game.AliceUTXO.Satoshis) || !game.Inited || game.Phase != "ready" {
		t.Errorf("state after a successful retry is not coherent: phase=%s inited=%v", game.Phase, game.Inited)
	}
}
