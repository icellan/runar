package main

import "testing"

// F-0512: a failed audit build or broadcast left the audit txid empty while the
// game reported a normal settlement, with nothing saying the audit is not
// on chain.
func TestAuditPublicationOutcomeReachesTheGameState(t *testing.T) {
	newFakeNode(t)
	house, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}

	// An input the node does not know: the broadcast is refused.
	game := &GameState{Round: 1, House: house, HouseUTXOs: []*UTXO{{
		Txid: "11" + "00000000000000000000000000000000000000000000000000000000000000",
		Vout: 0, Satoshis: 10_000, Script: house.P2PKH,
	}}}
	publishAudit(game)
	view := stateResponse(game)
	if view["auditStatus"] != "failed" {
		t.Fatalf("refused broadcast: auditStatus = %v, want failed", view["auditStatus"])
	}
	if last := game.Log[len(game.Log)-1]; last.Type != "error" {
		t.Fatalf("the game log does not say the audit failed: %+v", game.Log)
	}

	// No house output to pay for it.
	game = &GameState{Round: 2, House: house}
	publishAudit(game)
	if view := stateResponse(game); view["auditStatus"] != "failed" {
		t.Fatalf("no house output: auditStatus = %v, want failed", view["auditStatus"])
	}
}
