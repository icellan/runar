package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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

// When the reply to the broadcast is lost the node may hold the transaction, so
// the game must not say it was not published.
func TestAuditWithALostReplyIsReportedUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer srv.Close()
	t.Setenv("RPC_URL", srv.URL)
	house, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}

	game := &GameState{Round: 1, House: house, HouseUTXOs: []*UTXO{{
		Txid: "11" + "00000000000000000000000000000000000000000000000000000000000000",
		Vout: 0, Satoshis: 10_000, Script: house.P2PKH,
	}}}
	publishAudit(game)
	if game.AuditStatus != "unknown" {
		t.Fatalf("auditStatus = %q, want unknown", game.AuditStatus)
	}
	msg := game.Log[len(game.Log)-1].Message
	if !strings.Contains(msg, "outcome unknown") || strings.Contains(msg, "NOT published") {
		t.Fatalf("log message: %s", msg)
	}
}
