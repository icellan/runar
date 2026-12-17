package main

import (
	"net/http"
	"strings"
	"testing"
)

// F-0511: buildFundingTx computed
//
//	changeSats := aliceUTXO.Satoshis + bobUTXO.Satoshis - contractSats
//
// in uint64 with no sufficiency check. Inputs below the contract stake
// wrapped to ~2^64, the "change > 546" branch then added two outputs worth
// about 2^63 sats each, and the oversized tx was signed and sent to the node
// instead of the visitor getting an insufficient-funds message.
//
// What these tests prove: an underfunded pair (combined inputs below the
// stake) returns an "insufficient funds" error from buildFundingTx, and the
// bet handler answers 500 "insufficient funds" without any broadcast; exactly
// funded inputs are still accepted by the builder. What they do not prove:
// anything about fees (the builder has never deducted one) or per-wallet
// contributions: the builder pays the stake from the combined inputs and
// splits change evenly, so "each participant's share" is not a notion it has.
// The handler-side per-wallet fallback arithmetic the finding cites at
// main.go:469-470 no longer exists (F-0282 replaced it with applyTx).

func TestF0511_BuildFundingTx_UnderfundedInputsRefused(t *testing.T) {
	alice, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	lock := "51" // any parseable script; never reached when the inputs are short
	for name, sats := range map[string][2]uint64{
		"both below the stake": {5_000, 5_000},
		"sum one sat below":    {10_000, contractSats - 10_000 - 1},
		"both zero":            {0, 0},
		"tiny inputs":          {1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			aliceUTXO := &UTXO{Txid: strings.Repeat("11", 32), Vout: 0, Satoshis: sats[0], Script: alice.P2PKH}
			bobUTXO := &UTXO{Txid: strings.Repeat("22", 32), Vout: 0, Satoshis: sats[1], Script: bob.P2PKH}
			txHex, err := buildFundingTx(alice, bob, aliceUTXO, bobUTXO, lock, contractSats)
			if err == nil {
				t.Fatalf("underfunded inputs (%d + %d < %d) produced a signed tx: %.60s...", sats[0], sats[1], contractSats, txHex)
			}
			if !strings.Contains(err.Error(), "insufficient funds") {
				t.Fatalf("want an insufficient-funds error, got: %v", err)
			}
		})
	}
}

func TestF0511_BuildFundingTx_ExactlyFundedStillBuilds(t *testing.T) {
	alice, _ := newWallet()
	bob, _ := newWallet()
	aliceUTXO := &UTXO{Txid: strings.Repeat("11", 32), Vout: 0, Satoshis: contractSats / 2, Script: alice.P2PKH}
	bobUTXO := &UTXO{Txid: strings.Repeat("22", 32), Vout: 0, Satoshis: contractSats - contractSats/2, Script: bob.P2PKH}
	if _, err := buildFundingTx(alice, bob, aliceUTXO, bobUTXO, "51", contractSats); err != nil {
		t.Fatalf("exactly funded inputs refused: %v", err)
	}
}

func TestF0511_BetHandler_UnderfundedNeverReachesTheNode(t *testing.T) {
	isolateSessions(t)
	node := newFakeNode(t)
	jar := &cookieJar{}
	game := bettingGame(t, jar)
	game.mu.Lock()
	game.AliceUTXO.Satoshis = 5_000
	game.BobUTXO.Satoshis = 5_000
	game.mu.Unlock()

	// bettingGame leaves Bob's bet in place, so Alice's bet triggers the deploy.
	rec := betAs(t, jar, "alice", "over")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "insufficient funds") {
		t.Fatalf("want 500 insufficient funds, got %d %s", rec.Code, rec.Body.String())
	}
	if n := len(node.sends()); n != 0 {
		t.Fatalf("an underfunded funding tx reached the node: %d broadcast(s)", n)
	}
}
