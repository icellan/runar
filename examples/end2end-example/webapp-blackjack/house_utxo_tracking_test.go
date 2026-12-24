package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
)

// F-0220 -- the house's tracked UTXO set must survive the deck-commit,
// contract-deploy and audit-publication transactions.
//
// handleDealer appends each settle payout to game.HouseUTXOs, then publishes
// the audit data by spending only HouseUTXOs[0]. It used to replace the whole
// list with the audit transaction's change, so every other house output (the
// payouts received this round, anything else the house held) vanished from
// the tracked state while still sitting at the house address on chain. The
// deck-commit and contract-deploy paths replaced the list the same way.
//
// The handlers are driven end to end against the in-process fake node from
// player_utxo_tracking_test.go, which keeps a real UTXO set.
//
// Round 2 (review of the first fix): the change of the commit and audit
// transactions, the deploy change and the settle payouts used to be learned
// from a getrawtransaction lookup whose error was discarded. When the lookup
// failed, a spent input stayed tracked (the deal then 500'd after the commit
// tx was broadcast) or, on the audit path, the largest house output was
// dropped and nothing replaced it. All of them are now read from the
// transactions the app built, so TestHouseUTXOsTrackedWhenLookupsFail runs
// the same rounds behind a node whose every getrawtransaction fails.
//
// What this test proves: after a round the set of outpoints the game tracks
// for the house equals the set of unspent outputs at the house address on the
// fake chain (both for a round the house wins, which pays it a settle payout,
// and with an extra unrelated house output seeded before the deal), and the
// displayed house balance is their sum.
// What it does not prove: script validity or fee policy on a real node (the
// fake node runs no interpreter), nor the player side's bookkeeping (covered
// by TestPlayerFundsTrackedAcrossRounds).
func TestHouseUTXOsTrackedAcrossRound(t *testing.T) {
	for _, tc := range []struct {
		name    string
		outcome string
		seed    bool
	}{
		{"house wins, payout joins holdings", "lose", false},
		{"player wins", "win", false},
		{"unrelated house output seeded before deal", "lose", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := newFakeNode(t)
			jar := &cookieJar{}
			if rec := jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`)); rec.Code != 200 {
				t.Fatalf("new-game: %d %s", rec.Code, rec.Body.String())
			}
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			houseScript := game.House.P2PKH

			if tc.seed {
				node.mu.Lock()
				node.add("5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed", []fakeOut{{sats: 7_000, script: houseScript}})
				node.mu.Unlock()
				game.mu.Lock()
				game.HouseUTXOs = append(game.HouseUTXOs, &UTXO{
					Txid:     "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed",
					Vout:     0,
					Satoshis: 7_000,
					Script:   houseScript,
				})
				game.House.Balance += 7_000
				game.mu.Unlock()
			}

			playRound(t, jar, game, tc.outcome)

			game.mu.Lock()
			tracked := map[string]uint64{}
			for _, u := range game.HouseUTXOs {
				tracked[fmt.Sprintf("%s:%d", u.Txid, u.Vout)] = u.Satoshis
			}
			trackedSum := sumUTXOs(game.HouseUTXOs)
			shown := game.House.Balance
			game.mu.Unlock()

			node.mu.Lock()
			onChain := map[string]uint64{}
			for k, o := range node.utxos {
				if o.script == houseScript {
					onChain[k] = o.sats
				}
			}
			node.mu.Unlock()

			if fmt.Sprint(keys(tracked)) != fmt.Sprint(keys(onChain)) {
				t.Fatalf("house outpoints tracked %v, but unspent at the house address on chain %v", keys(tracked), keys(onChain))
			}
			if shown != trackedSum {
				t.Fatalf("displayed house balance %d, but tracked outputs sum to %d", shown, trackedSum)
			}
		})
	}
}

// lookupFailingProxy puts a server in front of node that fails every
// getrawtransaction and forwards everything else.
func lookupFailingProxy(t *testing.T, node *fakeNode) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		json.Unmarshal(body, &req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "getrawtransaction" {
			w.Write([]byte(`{"result":null,"error":{"code":-1,"message":"lookup unavailable"},"id":1}`))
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

func TestHouseUTXOsTrackedWhenLookupsFail(t *testing.T) {
	for _, outcome := range []string{"lose", "win", "push", "blackjack"} {
		t.Run(outcome, func(t *testing.T) {
			node := newFakeNode(t)
			jar := &cookieJar{}
			if rec := jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`)); rec.Code != 200 {
				t.Fatalf("new-game: %d %s", rec.Code, rec.Body.String())
			}
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			houseScript, playerScript := game.House.P2PKH, game.PlayerWallets[0].P2PKH
			lookupFailingProxy(t, node)

			playRound(t, jar, game, outcome)

			game.mu.Lock()
			tracked := map[string]uint64{}
			for _, u := range game.HouseUTXOs {
				tracked[fmt.Sprintf("%s:%d", u.Txid, u.Vout)] = u.Satoshis
			}
			houseShown, playerShown := game.House.Balance, game.Players[0].Balance
			game.mu.Unlock()

			node.mu.Lock()
			onChain := map[string]uint64{}
			for k, o := range node.utxos {
				if o.script == houseScript {
					onChain[k] = o.sats
				}
			}
			node.mu.Unlock()

			if fmt.Sprint(keys(tracked)) != fmt.Sprint(keys(onChain)) {
				t.Fatalf("house outpoints tracked %v, but unspent on chain %v", keys(tracked), keys(onChain))
			}
			if houseShown != node.holdings(houseScript) {
				t.Fatalf("displayed house balance %d, on chain %d", houseShown, node.holdings(houseScript))
			}
			if playerShown != node.holdings(playerScript) {
				t.Fatalf("displayed player balance %d, on chain %d", playerShown, node.holdings(playerScript))
			}
		})
	}
}

func keys(m map[string]uint64) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, fmt.Sprintf("%s=%d", k[:8], v))
	}
	sort.Strings(out)
	return out
}
