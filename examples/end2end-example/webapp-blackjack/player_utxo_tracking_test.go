package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
)

// F-0076 (follow-up) — a seat's funding UTXO must survive settlement.
//
// With buildDualFundingTx returning each party its own change (F-0076), the
// player's 99,000-sat change UTXO is the seat's real money. handleDealer then
// overwrote PlayerUTXOs[i] with the settle payout (push 1,000 / win 2,000 /
// blackjack 2,500) and set the balance to that payout, orphaning the change.
// A few rounds later the seat had no UTXO at all (e.g. win, loss, loss) and
// the next deal returned 500 "no UTXO for player N or house" after Round++ and
// after broadcasting the deck commitment.
//
// The handlers are driven end to end (new-game, deal, dealer, new-round)
// against an in-process fake node: it keeps a real UTXO set built from the
// transactions the app broadcasts, refuses a spend of an unknown or already
// spent outpoint, and refuses a transaction whose outputs exceed its inputs.
// Hand outcomes are forced between deal and dealer so each round's result is
// known.
//
// What this test proves: after every round of win/loss/loss, push/loss and
// blackjack/loss/loss, the balance the UI shows equals the sats actually
// sitting at the player's P2PKH on the fake chain, which equals 100,000 plus
// the round results (win +1,000, blackjack +1,500, push 0, loss -1,000; no
// dust is burnt along these paths); and the following deal succeeds.
// What it does not prove: script validity (the fake node runs no
// interpreter; buildDualFundingTx's signing is covered elsewhere), fee policy
// on a real node, or the house side's bookkeeping (not asserted here).
func TestPlayerFundsTrackedAcrossRounds(t *testing.T) {
	results := map[string]int64{"win": 1000, "blackjack": 1500, "push": 0, "lose": -1000}
	for _, seq := range [][]string{
		{"win", "lose", "lose"},
		{"push", "lose"},
		{"blackjack", "lose", "lose"},
	} {
		t.Run(strings.Join(seq, ","), func(t *testing.T) {
			node := newFakeNode(t)
			jar := &cookieJar{}
			if rec := jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`)); rec.Code != 200 {
				t.Fatalf("new-game: %d %s", rec.Code, rec.Body.String())
			}
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			playerScript := game.PlayerWallets[0].P2PKH

			want := int64(100_000)
			for round, outcome := range seq {
				playRound(t, jar, game, outcome)
				want += results[outcome]

				onChain := node.holdings(playerScript)
				shown := int64(jar.state(t)["players"].([]any)[0].(map[string]any)["balance"].(float64))
				if onChain != want {
					t.Fatalf("round %d (%s): player holds %d sats on chain, want %d", round+1, outcome, onChain, want)
				}
				if shown != onChain {
					t.Fatalf("round %d (%s): UI balance %d, but the player holds %d sats on chain", round+1, outcome, shown, onChain)
				}
				if rec := jar.send(t, handleNewRound, http.MethodPost, "/api/new-round", nil); rec.Code != 200 {
					t.Fatalf("new-round after round %d: %d %s", round+1, rec.Code, rec.Body.String())
				}
			}
			if rec := jar.send(t, handleDeal, http.MethodPost, "/api/deal", nil); rec.Code != 200 {
				t.Fatalf("deal after %v: %d %s", seq, rec.Code, rec.Body.String())
			}
		})
	}
}

func jarRequest(jar *cookieJar) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	for _, c := range jar.cookies {
		req.AddCookie(c)
	}
	return req
}

// playRound deals, forces player 0's outcome against a dealer standing on 20,
// and settles.
func playRound(t *testing.T, jar *cookieJar, game *GameState, outcome string) {
	t.Helper()
	if rec := jar.send(t, handleDeal, http.MethodPost, "/api/deal", nil); rec.Code != 200 {
		t.Fatalf("deal: %d %s", rec.Code, rec.Body.String())
	}
	game.mu.Lock()
	p := &game.Players[0]
	p.IsBust, p.IsStanding, p.IsBlackjack = false, true, false
	switch outcome {
	case "win":
		p.HandValue = 21
	case "blackjack":
		p.HandValue, p.IsBlackjack = 21, true
	case "push":
		p.HandValue = 20
	case "lose":
		p.HandValue = 18
	}
	game.Dealer.Hand = []Card{{Suit: game.Deck[0].Suit, Rank: 13}, {Suit: game.Deck[0].Suit, Rank: 12}}
	game.DeckPosition = len(game.Deck)
	game.Phase = "dealer-turn"
	game.mu.Unlock()

	if rec := jar.send(t, handleDealer, http.MethodPost, "/api/dealer", nil); rec.Code != 200 {
		t.Fatalf("dealer: %d %s", rec.Code, rec.Body.String())
	}
	game.mu.Lock()
	defer game.mu.Unlock()
	if game.Players[0].Outcome != outcome || game.Players[0].SettleTxid == "" {
		t.Fatalf("round did not settle as %q: outcome %q, settle txid %q", outcome, game.Players[0].Outcome, game.Players[0].SettleTxid)
	}
}

type fakeOut struct {
	sats   uint64
	script string
}

// fakeNode is a minimal JSON-RPC node with a real UTXO set.
type fakeNode struct {
	mu    sync.Mutex
	txs   map[string][]fakeOut
	utxos map[string]fakeOut // "txid:vout"
}

func newFakeNode(t *testing.T) *fakeNode {
	t.Helper()
	n := &fakeNode{txs: map[string][]fakeOut{}, utxos: map[string]fakeOut{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		json.Unmarshal(body, &req)
		result, err := n.handle(req.Method, req.Params)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			json.NewEncoder(w).Encode(map[string]any{"result": nil, "error": map[string]any{"code": -1, "message": err.Error()}, "id": 1})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"result": result, "error": nil, "id": 1})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)
	return n
}

func (n *fakeNode) add(txid string, outs []fakeOut) {
	n.txs[txid] = outs
	for i, o := range outs {
		n.utxos[fmt.Sprintf("%s:%d", txid, i)] = o
	}
}

func (n *fakeNode) holdings(scriptHex string) int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	var total int64
	for _, o := range n.utxos {
		if o.script == scriptHex {
			total += int64(o.sats)
		}
	}
	return total
}

func (n *fakeNode) handle(method string, params []json.RawMessage) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	switch method {
	case "generate":
		return []string{}, nil
	case "sendtoaddress":
		var addr string
		var btc float64
		json.Unmarshal(params[0], &addr)
		json.Unmarshal(params[1], &btc)
		a, err := script.NewAddressFromString(addr)
		if err != nil {
			return nil, err
		}
		lock, err := p2pkh.Lock(a)
		if err != nil {
			return nil, err
		}
		buf := make([]byte, 32)
		rand.Read(buf)
		txid := hex.EncodeToString(buf)
		n.add(txid, []fakeOut{{sats: uint64(btc*1e8 + 0.5), script: lock.String()}})
		return txid, nil
	case "sendrawtransaction":
		var raw string
		json.Unmarshal(params[0], &raw)
		tx, err := transaction.NewTransactionFromHex(raw)
		if err != nil {
			return nil, err
		}
		var in, out uint64
		var spent []string
		for _, i := range tx.Inputs {
			key := fmt.Sprintf("%s:%d", i.SourceTXID.String(), i.SourceTxOutIndex)
			o, ok := n.utxos[key]
			if !ok {
				return nil, fmt.Errorf("missing inputs: %s is unknown or spent", key)
			}
			in += o.sats
			spent = append(spent, key)
		}
		outs := make([]fakeOut, len(tx.Outputs))
		for i, o := range tx.Outputs {
			out += o.Satoshis
			outs[i] = fakeOut{sats: o.Satoshis, script: o.LockingScript.String()}
		}
		if out > in {
			return nil, fmt.Errorf("outputs %d exceed inputs %d", out, in)
		}
		for _, k := range spent {
			delete(n.utxos, k)
		}
		txid := tx.TxID().String()
		n.add(txid, outs)
		return txid, nil
	case "getrawtransaction":
		var txid string
		json.Unmarshal(params[0], &txid)
		outs, ok := n.txs[txid]
		if !ok {
			return nil, fmt.Errorf("no such transaction %s", txid)
		}
		vout := make([]map[string]any, len(outs))
		for i, o := range outs {
			vout[i] = map[string]any{"value": float64(o.sats) / 1e8, "n": i, "scriptPubKey": map[string]any{"hex": o.script}}
		}
		return map[string]any{"txid": txid, "vout": vout}, nil
	}
	return nil, fmt.Errorf("fake node: unsupported method %s", method)
}
