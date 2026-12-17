package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0281 / F-0282 -- the wallets' spendable outputs come from the
// transactions the app built, and every one of them stays tracked.
//
// F-0281: handleReveal added the winner's payout to the displayed balance but
// never kept the payout outpoint, and the next deployment replaced each
// wallet's single tracked UTXO with its new change, so the payout vanished
// from the total while it still sat at the winner's address on chain.
//
// F-0282: deployContract and handleReveal learned the new outputs by asking
// the node (findAllUTXOs, error discarded) and only updated state when that
// returned a match. With a failed or empty lookup the game still became
// "deployed"/"complete" while the consumed funding inputs stayed tracked as
// current change and the winner's balance stayed unchanged.
//
// A server in front of the stub node makes every getrawtransaction lookup
// fail, so the only source of the new outputs is the transaction the app
// itself built. The oracle for "what the wallets really hold" is derived from
// the transactions the node was sent: the initial outputs, plus every output
// of every sent tx, minus every outpoint a sent tx spends.
//
// What these tests prove: after a deploy, after a settlement and after the
// next round's deploy, each wallet's displayed balance equals the sats the
// sent transactions leave unspent at its address, even though no output
// lookup ever succeeds; the first round's payout still counts after the
// second deployment; and the consumed funding inputs are no longer tracked as
// current.
// What they do not prove: behaviour on a real node (stub only), script
// validity (the stub runs no interpreter), or that the funding tx's 50/50
// change split is a sensible policy.

func lookupFailingNode(t *testing.T, n *fakeNode) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string `json:"method"`
		}
		json.Unmarshal(body, &req)
		if req.Method == "getrawtransaction" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"result":null,"error":{"code":-1,"message":"lookup unavailable"},"id":1}`))
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		n.serve(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)
}

// unspentAt computes the sats left unspent at p2pkh by initial plus sent.
func unspentAt(t *testing.T, initial []*UTXO, sent []string, p2pkh string) uint64 {
	t.Helper()
	live := map[string]uint64{}
	for _, u := range initial {
		if u.Script == p2pkh {
			live[fmt.Sprintf("%s:%d", u.Txid, u.Vout)] = u.Satoshis
		}
	}
	// Outputs first (a spend may precede the funding of a later tx in list
	// order only if the list is out of order, which the node forbids).
	for _, h := range sent {
		tx, err := transaction.NewTransactionFromHex(h)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range tx.Inputs {
			delete(live, fmt.Sprintf("%s:%d", in.SourceTXID.String(), in.SourceTxOutIndex))
		}
		for i, o := range tx.Outputs {
			if o.LockingScript.String() == p2pkh {
				live[fmt.Sprintf("%s:%d", tx.TxID().String(), i)] = o.Satoshis
			}
		}
	}
	var total uint64
	for _, v := range live {
		total += v
	}
	return total
}

func TestHoldings_TrackedFromBuiltTransactionsAcrossRounds(t *testing.T) {
	isolateSessions(t)
	node := newFakeNode(t)
	lookupFailingNode(t, node)
	jar := &cookieJar{}
	game := bettingGame(t, jar)

	game.mu.Lock()
	initial := []*UTXO{game.AliceUTXO, game.BobUTXO}
	alice, bob := game.Alice.P2PKH, game.Bob.P2PKH
	consumed := map[string]bool{}
	for _, u := range initial {
		consumed[fmt.Sprintf("%s:%d", u.Txid, u.Vout)] = true
	}
	game.mu.Unlock()

	check := func(stage string) {
		t.Helper()
		game.mu.Lock()
		defer game.mu.Unlock()
		sent := node.sends()
		wantA := int64(unspentAt(t, initial, sent, alice))
		wantB := int64(unspentAt(t, initial, sent, bob))
		if game.AliceBalance != wantA || game.BobBalance != wantB {
			t.Fatalf("%s: displayed balances alice %d bob %d, but the sent transactions leave alice %d bob %d unspent", stage, game.AliceBalance, game.BobBalance, wantA, wantB)
		}
		for _, u := range []*UTXO{game.AliceUTXO, game.BobUTXO} {
			if u != nil && consumed[fmt.Sprintf("%s:%d", u.Txid, u.Vout)] && len(sent) > 0 {
				t.Fatalf("%s: tracked funding input %s:%d was spent by a sent transaction", stage, u.Txid, u.Vout)
			}
		}
	}

	if rec := betAs(t, jar, "alice", "over"); rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body.String())
	}
	game.mu.Lock()
	if game.Phase != "deployed" {
		t.Fatalf("phase %q after deploy", game.Phase)
	}
	game.mu.Unlock()
	check("after deploy 1")

	rec := reveal(t, jar)
	if rec.Code != http.StatusOK {
		t.Fatalf("reveal: %d %s", rec.Code, rec.Body.String())
	}
	res := decodeSettle(t, rec)
	check("after settlement (" + res.Winner + " won)")

	if rec := jar.send(t, handleNewRound, http.MethodPost, "/api/round/new", nil); rec.Code != http.StatusOK {
		t.Fatalf("new round: %d %s", rec.Code, rec.Body.String())
	}
	if rec := betAs(t, jar, "alice", "over"); rec.Code != http.StatusOK {
		t.Fatalf("second deploy: %d %s", rec.Code, rec.Body.String())
	}
	check("after deploy 2 (the first payout must still count)")

	game.mu.Lock()
	defer game.mu.Unlock()
	winnerBal := game.AliceBalance
	if strings.EqualFold(res.Winner, "bob") {
		winnerBal = game.BobBalance
	}
	if winnerBal < contractSats {
		t.Fatalf("winner's balance %d is below the %d-sat payout it received", winnerBal, contractSats)
	}
}
