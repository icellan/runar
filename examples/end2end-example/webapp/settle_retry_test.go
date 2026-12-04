package main

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0127 (CX-BUG-111) — the settle-side twin of F-0100.
//
// handleReveal used to roll the oracle price, build the settle spend and
// broadcast it, keeping the price, the winner and the spend txid in handler
// locals only. When the broadcast failed in a way that may still have reached
// the node (lost reply, accept-then-error), or when it succeeded and mine(1)
// failed, the game stayed "deployed" with no record of the spend. The next
// reveal rolled a NEW price and built a different spend of the same contract
// outpoint: the node refuses it as a conflict of the first, so the round could
// never settle, and the first price was silently replaced.
//
// The fix commits the price, winner and signed settle tx in the game before
// the broadcast (pendingSettle) and classifies a failed broadcast with the
// same rule as the funding side (sendTxOnce): only a typed node refusal plus a
// typed -5 "not found" for the txid means nothing was sent, and only then may
// the next reveal roll a fresh price. Every other outcome keeps the committed
// spend, and a later reveal adopts it by txid or resends the same bytes. A
// broadcast that succeeded but whose block was not mined stays committed too;
// the next reveal adopts it and returns the same result.
//
// What these tests prove (stub node, which refuses mempool conflicts and
// already-known txs): broadcast-ok + mine-fails ends, on the next reveal, with
// the original price/winner and exactly one settle tx sent; an accept-then-
// error reply is adopted with one broadcast; a lost reply is adopted by txid
// without a second broadcast; a broadcast that never arrived is resent
// byte-for-byte; a refused resend of a possibly-sent spend keeps it committed;
// a definite refusal (typed error + not-found) lets the next reveal settle,
// with a fresh roll allowed because nothing was sent; the game stays
// protected from eviction while a spend is committed. The reported price is
// checked against the price pushed in the settle tx actually sent.
// What they do not prove: anything on a real node (no regtest run), anything
// across a process restart (pendingSettle is in memory only), or recovery
// when the node refuses every resend of a possibly-sent spend (the game stays
// in "deployed" and protected, by design, as on the funding side).

// settleResult is the reveal response the tests read.
type settleResult struct {
	Oracle  int    `json:"oracle"`
	Winner  string `json:"winner"`
	SpendTx string `json:"spendTx"`
}

// deployedViaBet deploys a round through handleBet against a stub node whose
// first sendrawtransaction (the funding tx) succeeds and whose later sends
// follow settleModes. Alice bets "over", threshold 50.
func deployedViaBet(t *testing.T, settleModes ...string) (*fakeNode, *cookieJar, *GameState) {
	t.Helper()
	isolateSessions(t)
	node := newFakeNode(t, append([]string{"ok"}, settleModes...)...)
	jar := &cookieJar{}
	game := bettingGame(t, jar)
	if rec := betAs(t, jar, "alice", "over"); rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(node.sends()); n != 1 {
		t.Fatalf("deploy: want one funding broadcast, got %d", n)
	}
	return node, jar, game
}

func reveal(t *testing.T, jar *cookieJar) *httptest.ResponseRecorder {
	t.Helper()
	return jar.send(t, handleReveal, http.MethodPost, "/api/round/reveal", nil)
}

func decodeSettle(t *testing.T, rec *httptest.ResponseRecorder) settleResult {
	t.Helper()
	var out settleResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("reveal response: %v (%s)", err, rec.Body.String())
	}
	return out
}

// settlePrice reads the price a settle tx commits to: the first push of its
// unlocking script (buildSettleTx), minimally encoded.
func settlePrice(t *testing.T, txHex string) int {
	t.Helper()
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := tx.Inputs[0].UnlockingScript.Chunks()
	if err != nil || len(chunks) == 0 {
		t.Fatalf("settle unlocking script: %v", err)
	}
	c := chunks[0]
	if c.Op >= script.Op1 && c.Op <= script.Op16 {
		return int(c.Op-script.Op1) + 1
	}
	le := c.Data
	be := make([]byte, len(le))
	for i := range le {
		be[len(le)-1-i] = le[i]
	}
	return int(new(big.Int).SetBytes(be).Int64())
}

// checkSettledWith asserts the round completed with the price, winner and
// spend of settleHex, and that History holds exactly that result.
func checkSettledWith(t *testing.T, game *GameState, res settleResult, settleHex string) {
	t.Helper()
	price := settlePrice(t, settleHex)
	wantWinner := "bob"
	if price > 50 { // alice bet over, threshold 50
		wantWinner = "alice"
	}
	if res.Oracle != price || res.Winner != wantWinner || res.SpendTx != stubTxid(settleHex) {
		t.Fatalf("reveal reported oracle=%d winner=%q spend=%q; the settle tx sent commits to price %d (winner %q), txid %q",
			res.Oracle, res.Winner, res.SpendTx, price, wantWinner, stubTxid(settleHex))
	}
	game.mu.Lock()
	defer game.mu.Unlock()
	if game.Phase != "complete" {
		t.Fatalf("round did not complete: phase=%q", game.Phase)
	}
	if len(game.History) != 1 {
		t.Fatalf("want one round result, got %d", len(game.History))
	}
	h := game.History[0]
	if h.Oracle != price || h.Winner != wantWinner || h.SpendTx != stubTxid(settleHex) {
		t.Fatalf("recorded result %+v does not match the settle tx sent (price %d)", h, price)
	}
}

func protected(jar *cookieJar) bool {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	return sessionHoldsLiveKeys(sessions[jar.cookies[0].Value])
}

func TestSettleRetry_MineFailsKeepsTheCommittedResult(t *testing.T) {
	// CX-BUG-111's literal case: the node accepts the settle spend, then the
	// block is not mined. The next reveal must finish the SAME settlement.
	node, jar, game := deployedViaBet(t)
	node.mu.Lock()
	node.generateFails = 1
	node.mu.Unlock()

	rec := reveal(t, jar)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "mine") {
		t.Fatalf("expected the reveal to fail at mine: %d %s", rec.Code, rec.Body.String())
	}
	if !protected(jar) {
		t.Fatalf("a game with a broadcast settle spend is not protected from eviction")
	}

	rec = reveal(t, jar)
	if rec.Code != http.StatusOK {
		t.Fatalf("reveal after a failed settle mine was refused: %d %s", rec.Code, rec.Body.String())
	}
	sends := node.sends()
	if len(sends) != 2 {
		t.Fatalf("want one funding + one settle broadcast, got %d sends", len(sends))
	}
	checkSettledWith(t, game, decodeSettle(t, rec), sends[1])
	if n := node.accepted(); n != 2 {
		t.Fatalf("want exactly one accepted settle tx (2 in mempool), got %d", n)
	}
}

func TestSettleRetry_AcceptedThenErrorReplyIsAdopted(t *testing.T) {
	// The F-0100 round-2 hole, settle side: the node accepts the spend and
	// replies with a JSON-RPC error object.
	for _, mode := range []string{"acceptErr", "acceptErr500"} {
		t.Run(mode, func(t *testing.T) {
			node, jar, game := deployedViaBet(t, mode)
			rec := reveal(t, jar)
			if rec.Code != http.StatusOK {
				t.Fatalf("a settle spend the node accepted was not adopted: %d %s", rec.Code, rec.Body.String())
			}
			sends := node.sends()
			if len(sends) != 2 {
				t.Fatalf("want exactly one settle broadcast, got %d sends", len(sends))
			}
			checkSettledWith(t, game, decodeSettle(t, rec), sends[1])
		})
	}
}

func TestSettleRetry_UnknownOutcomeNeverBuildsASecondSpend(t *testing.T) {
	// "drop": the node took the spend, the reply was lost. "lost": the spend
	// never arrived. Either way the next reveal reconciles by txid or resends
	// the same bytes; it never rolls a new price.
	for _, mode := range []string{"drop", "lost"} {
		t.Run(mode, func(t *testing.T) {
			node, jar, game := deployedViaBet(t, mode)
			rec := reveal(t, jar)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("expected the settle broadcast to fail: %d %s", rec.Code, rec.Body.String())
			}
			if !protected(jar) {
				t.Fatalf("a game whose settle spend may be in the mempool is not protected from eviction")
			}
			first := node.sends()[1]

			rec = reveal(t, jar)
			if rec.Code != http.StatusOK {
				t.Fatalf("retry of the settlement was refused: %d %s", rec.Code, rec.Body.String())
			}
			sends := node.sends()
			for i, s := range sends[1:] {
				if s != first {
					t.Fatalf("settle broadcast %d differs from the first settle tx (a new price was rolled)", i+1)
				}
			}
			wantSends := map[string]int{"drop": 2, "lost": 3}[mode]
			if len(sends) != wantSends {
				t.Fatalf("%s: want %d sends in total, got %d", mode, wantSends, len(sends))
			}
			checkSettledWith(t, game, decodeSettle(t, rec), first)
			if n := node.accepted(); n != 2 {
				t.Fatalf("want exactly one accepted settle tx, got %d in mempool", n-1)
			}
		})
	}
}

func TestSettleRetry_RefusedResendStaysCommitted(t *testing.T) {
	// Once a settle spend may have been broadcast, a refusal of its resend
	// does not prove the node never had it: the next reveal still sends the
	// same bytes.
	node, jar, game := deployedViaBet(t, "lost", "reject", "ok")
	if rec := reveal(t, jar); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected the first settle broadcast to fail: %d %s", rec.Code, rec.Body.String())
	}
	if rec := reveal(t, jar); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected the resend to be refused: %d %s", rec.Code, rec.Body.String())
	}
	if !protected(jar) {
		t.Fatalf("a refused resend dropped eviction protection")
	}
	rec := reveal(t, jar)
	if rec.Code != http.StatusOK {
		t.Fatalf("third reveal: %d %s", rec.Code, rec.Body.String())
	}
	sends := node.sends()
	if len(sends) != 4 || sends[2] != sends[1] || sends[3] != sends[1] {
		t.Fatalf("want the same settle bytes sent three times, got %d sends", len(sends))
	}
	checkSettledWith(t, game, decodeSettle(t, rec), sends[1])
}

func TestSettleRetry_DefiniteRefusalAllowsAFreshRoll(t *testing.T) {
	// A typed refusal plus a typed not-found for the txid proves nothing was
	// sent, so the committed spend is dropped and the next reveal settles with
	// a fresh roll. Exactly one settle tx ends up accepted.
	//
	// The release is observed through behaviour, not through the unexported
	// field: the node refuses `refusals` settle attempts in a row. A released
	// commitment rolls a new price each time, so the refused spends cannot all
	// be the same bytes (all equal has probability 100^-(refusals-1) = 1e-10);
	// a commitment kept after a proven refusal would resend the same bytes
	// every time.
	const refusals = 6
	for _, mode := range []string{"reject", "reject500"} {
		t.Run(mode, func(t *testing.T) {
			modes := make([]string, refusals)
			for i := range modes {
				modes[i] = mode
			}
			node, jar, game := deployedViaBet(t, modes...)
			for i := 0; i < refusals; i++ {
				rec := reveal(t, jar)
				if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "nothing sent") {
					t.Fatalf("reveal %d: expected a nothing-sent refusal: %d %s", i, rec.Code, rec.Body.String())
				}
			}
			if phase, _, _, _, _, _ := snapshot(game); phase != "deployed" {
				t.Fatalf("after definite refusals: phase=%q, want deployed", phase)
			}
			refused := node.sends()[1:]
			distinct := map[string]bool{}
			for _, s := range refused {
				distinct[s] = true
			}
			if len(distinct) < 2 {
				t.Fatalf("%d proven refusals all resent the same settle bytes: the commitment was not released", refusals)
			}

			rec := reveal(t, jar)
			if rec.Code != http.StatusOK {
				t.Fatalf("retry after definite refusals was refused: %d %s", rec.Code, rec.Body.String())
			}
			sends := node.sends()
			if len(sends) != refusals+2 {
				t.Fatalf("want %d sends (funding, %d refused settles, settle), got %d", refusals+2, refusals, len(sends))
			}
			checkSettledWith(t, game, decodeSettle(t, rec), sends[len(sends)-1])
			if n := node.accepted(); n != 2 {
				t.Fatalf("want exactly one accepted settle tx, got %d in mempool", n-1)
			}
		})
	}
}
