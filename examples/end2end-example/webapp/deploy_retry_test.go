package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0100 (CX-BUG-110, CL-BUG-429 PriceBet half) — a failed deploy must not
// wedge the round.
//
// handleBet records both bets and only then calls deployContract. Any failure
// on that path (compile, funding-build, broadcast) used to return with the
// phase still "betting" and both bets set: a further bet got "already bet", a
// new round needs ready/complete and /api/init refuses "betting", so the
// visitor could only wait for the session to expire.
//
// The fix distinguishes two failure outcomes:
//   - nothing sent: the failure happened before broadcast, or the node
//     answered the broadcast with a JSON-RPC error object AND then answered a
//     lookup of the tx's txid with "not found" (-5). No contract can exist; the
//     next bet starts the round's bets over and deploys again. (If the lookup
//     finds the tx, it is adopted: a node or gateway can accept and still
//     reply with an error.)
//   - outcome unknown: the broadcast got no node answer (transport error, lost
//     reply, unparseable body). The tx may be in the mempool, so the exact
//     signed bytes are kept, the bets are frozen, and the next bet first asks
//     the node for that txid and otherwise resends the same bytes. A rebuilt tx
//     with a different script could orphan a contract the app has no record
//     of; resending identical bytes cannot.
//
// What these tests prove: against a stub node, a transient funding-build
// failure and a node rejection (in both the HTTP 200 and the bitcoind-style
// HTTP 500 error shape) are retryable with the original wallets and end in
// exactly one accepted funding tx; a lost broadcast reply is reconciled by
// txid without a second broadcast, and a broadcast that never arrived is
// resent byte-for-byte; a bet contradicting a possibly-broadcast tx is refused
// without any broadcast; a game with an unknown-outcome tx is protected from
// eviction; a tx the node accepted but answered with an error object is
// adopted with one broadcast; a refused resend of an unknown-outcome tx keeps
// it pending (a changed bet stays refused, the session stays protected). The
// stub refuses mempool conflicts, so "exactly one accepted" means a second
// funding tx could not have got in. The broadcast-ok / mine-fails case (closed by F-0099) is pinned
// here as a characterization test: the round still reaches "complete".
// What they do not prove: anything on a real node (stub only, no regtest), or
// recovery when the node definitively rejects a resend of an unknown-outcome
// tx (the game stays frozen in that case by design — see report), or anything
// across a process restart.

// fakeNode is a stateful stub RPC node. Each sendrawtransaction is answered
// according to sendModes[i] (defaulting to "ok"):
//
//	ok           accept into the mempool, return the txid
//	reject       JSON-RPC error object, HTTP 200
//	reject500    JSON-RPC error object, HTTP 500 (bitcoind's shape)
//	drop         accept into the mempool, then close the connection unanswered
//	lost         close the connection unanswered without accepting
//	acceptErr    accept into the mempool, then reply with a JSON-RPC error
//	             object at HTTP 200 (a gateway or node that errors after
//	             accepting)
//	acceptErr500 the same at HTTP 500
//
// Like a real node it refuses ("txn-mempool-conflict") a tx spending an
// outpoint a different mempool tx already spends, and refuses
// ("txn-already-known") a tx it already holds, whatever the mode says: so
// "exactly one accepted" means a second funding tx could not have got in.
// getrawtransaction of an unknown txid answers bitcoind's -5 "No such mempool
// or blockchain transaction". generate fails while generateFails > 0;
// getnewaddress always fails, so mine() fails exactly when generate does.
type fakeNode struct {
	mu            sync.Mutex
	sendModes     []string
	sent          []string
	mempool       map[string]bool
	spent         map[string]string // "txid:vout" -> spending mempool txid
	generateFails int
}

func newFakeNode(t *testing.T, sendModes ...string) *fakeNode {
	t.Helper()
	n := &fakeNode{sendModes: sendModes, mempool: map[string]bool{}, spent: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(n.serve))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)
	return n
}

func (n *fakeNode) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	n.mu.Lock()
	defer n.mu.Unlock()

	ok := func(result string) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"result":` + result + `,"error":null,"id":1}`))
	}
	failWith := func(status, code int, msg string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(fmt.Sprintf(`{"result":null,"error":{"code":%d,"message":%q},"id":1}`, code, msg)))
	}
	fail := func(status int) { failWith(status, -26, "stub node refused") }
	hangUp := func() {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close()
		}
	}

	switch req.Method {
	case "sendrawtransaction":
		var hexTx string
		_ = json.Unmarshal(req.Params[0], &hexTx)
		mode := "ok"
		if i := len(n.sent); i < len(n.sendModes) {
			mode = n.sendModes[i]
		}
		n.sent = append(n.sent, hexTx)
		txid := stubTxid(hexTx)
		if mode == "lost" {
			hangUp()
			return
		}
		if n.mempool[txid] {
			failWith(http.StatusInternalServerError, -27, "txn-already-known")
			return
		}
		if mode == "reject" || mode == "reject500" {
			fail(map[string]int{"reject": http.StatusOK, "reject500": http.StatusInternalServerError}[mode])
			return
		}
		if !n.acceptLocked(hexTx, txid) {
			failWith(http.StatusInternalServerError, -26, "txn-mempool-conflict")
			return
		}
		switch mode {
		case "ok":
			ok(`"` + txid + `"`)
		case "drop":
			hangUp()
		case "acceptErr":
			failWith(http.StatusOK, -32603, "upstream timed out")
		case "acceptErr500":
			failWith(http.StatusInternalServerError, -32603, "upstream timed out")
		}
	case "getrawtransaction":
		var txid string
		_ = json.Unmarshal(req.Params[0], &txid)
		if n.mempool[txid] {
			ok(`{"txid":"` + txid + `","vout":[]}`)
			return
		}
		failWith(http.StatusInternalServerError, -5, "No such mempool or blockchain transaction")
	case "generate":
		if n.generateFails > 0 {
			n.generateFails--
			fail(http.StatusOK)
			return
		}
		ok(`[]`)
	default:
		fail(http.StatusOK)
	}
}

// acceptLocked adds the tx to the mempool unless one of its inputs is already
// spent by another mempool tx. Caller holds n.mu.
func (n *fakeNode) acceptLocked(hexTx, txid string) bool {
	tx, err := transaction.NewTransactionFromHex(hexTx)
	if err != nil {
		return false
	}
	var outpoints []string
	for _, in := range tx.Inputs {
		op := fmt.Sprintf("%s:%d", in.SourceTXID.String(), in.SourceTxOutIndex)
		if other, taken := n.spent[op]; taken && other != txid {
			return false
		}
		outpoints = append(outpoints, op)
	}
	for _, op := range outpoints {
		n.spent[op] = txid
	}
	n.mempool[txid] = true
	return true
}

func stubTxid(hexTx string) string {
	tx, err := transaction.NewTransactionFromHex(hexTx)
	if err != nil {
		return ""
	}
	return tx.TxID().String()
}

// accepted returns the funding/settle txids the stub put in its mempool.
func (n *fakeNode) accepted() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.mempool)
}

func (n *fakeNode) sends() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.sent...)
}

func betAs(t *testing.T, jar *cookieJar, player, choice string) *httptest.ResponseRecorder {
	t.Helper()
	return jar.send(t, handleBet, http.MethodPost, "/api/round/bet",
		[]byte(`{"player":"`+player+`","choice":"`+choice+`"}`))
}

func snapshot(game *GameState) (phase, aliceBet, bobBet, contractTxid string, alice, bob *Wallet) {
	game.mu.Lock()
	defer game.mu.Unlock()
	return game.Phase, game.AliceBet, game.BobBet, game.ContractTxid, game.Alice, game.Bob
}

func TestDeployRetry_BuildFailureThenRetrySucceeds(t *testing.T) {
	isolateSessions(t)
	node := newFakeNode(t)
	jar := &cookieJar{}
	game := bettingGame(t, jar)
	_, _, _, _, alice, bob := snapshot(game)

	// A transient funding-build failure: Alice's UTXO script cannot be parsed.
	game.mu.Lock()
	goodScript := game.AliceUTXO.Script
	game.AliceUTXO.Script = "zz"
	game.mu.Unlock()

	rec := betAs(t, jar, "alice", "over")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "build funding tx") {
		t.Fatalf("expected the bet to fail building the funding tx: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(node.sends()); n != 0 {
		t.Fatalf("a build failure reached the node: %d broadcasts", n)
	}

	game.mu.Lock()
	game.AliceUTXO.Script = goodScript
	game.mu.Unlock()

	// Same visitor, same wallets: betting again must deploy.
	rec = betAs(t, jar, "alice", "under")
	if rec.Code != http.StatusOK {
		t.Fatalf("retry after a build failure was refused: %d %s", rec.Code, rec.Body.String())
	}
	phase, aliceBet, bobBet, txid, a, b := snapshot(game)
	if phase != "deployed" || txid == "" {
		t.Fatalf("retry did not deploy: phase=%q contractTxid=%q", phase, txid)
	}
	if a != alice || b != bob {
		t.Fatalf("retry replaced the wallets")
	}
	if aliceBet != "under" || bobBet != "over" {
		t.Fatalf("retry did not apply the new bet: alice=%q bob=%q", aliceBet, bobBet)
	}
	if n := len(node.sends()); n != 1 {
		t.Fatalf("want exactly one funding broadcast, got %d", n)
	}
}

func TestDeployRetry_CompileFailureThenRetrySucceeds(t *testing.T) {
	// CX-BUG-110's literal case: a transient compiler error (here the
	// contract source cannot be found), then the same game deploys.
	isolateSessions(t)
	node := newFakeNode(t)
	jar := &cookieJar{}
	game := bettingGame(t, jar)
	_, _, _, _, alice, bob := snapshot(game)

	saved := sourceLangs["ts"]
	t.Cleanup(func() { sourceLangs["ts"] = saved })
	broken := saved
	broken.filename = "Missing.runar.ts"
	sourceLangs["ts"] = broken

	rec := betAs(t, jar, "alice", "over")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "compile:") {
		t.Fatalf("expected the bet to fail compiling: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(node.sends()); n != 0 {
		t.Fatalf("a compile failure reached the node: %d broadcasts", n)
	}

	sourceLangs["ts"] = saved
	rec = betAs(t, jar, "alice", "over")
	if rec.Code != http.StatusOK {
		t.Fatalf("retry after a compile failure was refused: %d %s", rec.Code, rec.Body.String())
	}
	phase, _, _, txid, a, b := snapshot(game)
	if phase != "deployed" || txid == "" || a != alice || b != bob {
		t.Fatalf("retry did not deploy with the original wallets: phase=%q txid=%q", phase, txid)
	}
	if n := len(node.sends()); n != 1 {
		t.Fatalf("want exactly one funding broadcast, got %d", n)
	}
}

func TestDeployRetry_NodeRejectionThenRetrySucceeds(t *testing.T) {
	for _, mode := range []string{"reject", "reject500"} {
		t.Run(mode, func(t *testing.T) {
			isolateSessions(t)
			node := newFakeNode(t, mode, "ok")
			jar := &cookieJar{}
			game := bettingGame(t, jar)
			_, _, _, _, alice, bob := snapshot(game)

			rec := betAs(t, jar, "alice", "over")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("expected the broadcast to fail: %d %s", rec.Code, rec.Body.String())
			}
			// The bets the visitor placed survive the failure.
			if phase, aliceBet, _, _, _, _ := snapshot(game); phase != "betting" || aliceBet != "over" {
				t.Fatalf("after a rejected broadcast: phase=%q aliceBet=%q", phase, aliceBet)
			}
			// A refusal is a node answer: classified "nothing sent", not
			// "outcome unknown".
			game.mu.Lock()
			pending := game.pendingFundingTx
			game.mu.Unlock()
			sessionsMu.Lock()
			live := sessionHoldsLiveKeys(sessions[jar.cookies[0].Value])
			sessionsMu.Unlock()
			if pending != "" || live {
				t.Fatalf("a refused broadcast was treated as possibly sent (pending=%t, protected=%t)", pending != "", live)
			}

			// Only the nothing-sent state accepts a changed bet.
			rec = betAs(t, jar, "alice", "under")
			if rec.Code != http.StatusOK {
				t.Fatalf("retry after a node rejection was refused: %d %s", rec.Code, rec.Body.String())
			}
			phase, aliceBet, bobBet, txid, a, b := snapshot(game)
			if phase != "deployed" || txid == "" || a != alice || b != bob {
				t.Fatalf("retry did not deploy with the original wallets: phase=%q txid=%q", phase, txid)
			}
			if aliceBet != "under" || bobBet != "over" {
				t.Fatalf("retry did not apply the changed bet: alice=%q bob=%q", aliceBet, bobBet)
			}
			if n := node.accepted(); n != 1 {
				t.Fatalf("want exactly one accepted funding tx, got %d", n)
			}
		})
	}
}

func TestDeployRetry_UnknownBroadcastOutcomeNeverBuildsASecondTx(t *testing.T) {
	// "drop": the node took the tx and the reply was lost. "lost": the tx never
	// arrived. The app cannot tell these apart from the error alone.
	for _, mode := range []string{"drop", "lost"} {
		t.Run(mode, func(t *testing.T) {
			isolateSessions(t)
			node := newFakeNode(t, mode, "ok")
			jar := &cookieJar{}
			game := bettingGame(t, jar)
			_, _, _, _, alice, bob := snapshot(game)

			rec := betAs(t, jar, "alice", "over")
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("expected the broadcast to fail: %d %s", rec.Code, rec.Body.String())
			}
			first := node.sends()
			if len(first) != 1 {
				t.Fatalf("want one broadcast attempt, got %d", len(first))
			}

			// The coins may already sit in this game's contract: keep the keys.
			sessionsMu.Lock()
			live := sessionHoldsLiveKeys(sessions[jar.cookies[0].Value])
			sessionsMu.Unlock()
			if !live {
				t.Fatalf("a game whose funding tx may be in the mempool is not protected from eviction")
			}

			// A changed bet would need a different script: refused, nothing sent.
			rec = betAs(t, jar, "alice", "under")
			if rec.Code == http.StatusOK {
				t.Fatalf("a bet contradicting a possibly-broadcast funding tx was accepted: %s", rec.Body.String())
			}
			if n := len(node.sends()); n != 1 {
				t.Fatalf("a contradicting bet reached the node: %d broadcasts", n)
			}

			// Retrying the recorded bet reconciles or resends the same bytes.
			rec = betAs(t, jar, "bob", "under")
			if rec.Code != http.StatusOK {
				t.Fatalf("retry of the recorded bet was refused: %d %s", rec.Code, rec.Body.String())
			}
			phase, aliceBet, bobBet, txid, a, b := snapshot(game)
			if phase != "deployed" || a != alice || b != bob || aliceBet != "over" || bobBet != "under" {
				t.Fatalf("retry did not deploy the original round: phase=%q alice=%q bob=%q", phase, aliceBet, bobBet)
			}
			if want := stubTxid(first[0]); txid != want {
				t.Fatalf("recorded contract %q is not the first funding tx %q", txid, want)
			}
			sends := node.sends()
			for i, s := range sends {
				if s != first[0] {
					t.Fatalf("broadcast %d differs from the first funding tx", i)
				}
			}
			wantSends := map[string]int{"drop": 1, "lost": 2}[mode]
			if len(sends) != wantSends {
				t.Fatalf("%s: want %d broadcasts of the same bytes, got %d", mode, wantSends, len(sends))
			}
			if n := node.accepted(); n != 1 {
				t.Fatalf("want exactly one accepted funding tx, got %d", n)
			}
		})
	}
}

func TestDeployRetry_AcceptedThenErrorReplyIsAdopted(t *testing.T) {
	// F-0100 review: the node (or a gateway in front of it) accepts the
	// funding tx and then answers with a JSON-RPC error object. Trusting the
	// error as "refused, nothing sent" left a funded contract unrecorded and
	// evictable, and a changed bet then broadcast a second, conflicting tx.
	// A first-send error object is only "nothing sent" once the node also says
	// it does not have the txid.
	for _, mode := range []string{"acceptErr", "acceptErr500"} {
		t.Run(mode, func(t *testing.T) {
			isolateSessions(t)
			node := newFakeNode(t, mode)
			jar := &cookieJar{}
			game := bettingGame(t, jar)
			_, _, _, _, alice, bob := snapshot(game)

			rec := betAs(t, jar, "alice", "over")
			if rec.Code != http.StatusOK {
				t.Fatalf("a funding tx the node accepted was not adopted: %d %s", rec.Code, rec.Body.String())
			}
			sends := node.sends()
			if len(sends) != 1 {
				t.Fatalf("want exactly one broadcast, got %d", len(sends))
			}
			phase, _, _, txid, a, b := snapshot(game)
			if phase != "deployed" || txid != stubTxid(sends[0]) || a != alice || b != bob {
				t.Fatalf("accepted tx not recorded: phase=%q contractTxid=%q want %q", phase, txid, stubTxid(sends[0]))
			}
			if n := node.accepted(); n != 1 {
				t.Fatalf("want exactly one accepted funding tx, got %d", n)
			}
		})
	}
}

func TestDeployRetry_RefusedResendStaysPending(t *testing.T) {
	// Once a funding tx may have been broadcast, a node refusal of the resend
	// does not prove it was never accepted (the node may already have it, or
	// a block may). The game must stay frozen on those bytes: a changed bet is
	// refused with no broadcast, and the session stays protected.
	isolateSessions(t)
	node := newFakeNode(t, "lost", "reject")
	jar := &cookieJar{}
	game := bettingGame(t, jar)

	if rec := betAs(t, jar, "alice", "over"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected the first broadcast to fail: %d %s", rec.Code, rec.Body.String())
	}
	if rec := betAs(t, jar, "alice", "over"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected the resend to be refused: %d %s", rec.Code, rec.Body.String())
	}
	if n := len(node.sends()); n != 2 {
		t.Fatalf("want two broadcasts of the same bytes, got %d", n)
	}

	rec := betAs(t, jar, "alice", "under")
	if rec.Code == http.StatusOK {
		t.Fatalf("a changed bet was accepted after a refused resend: %s", rec.Body.String())
	}
	if n := len(node.sends()); n != 2 {
		t.Fatalf("a changed bet after a refused resend reached the node: %d broadcasts", n)
	}
	sessionsMu.Lock()
	live := sessionHoldsLiveKeys(sessions[jar.cookies[0].Value])
	sessionsMu.Unlock()
	if !live {
		t.Fatalf("a refused resend dropped eviction protection")
	}
	if phase, aliceBet, _, _, _, _ := snapshot(game); phase != "betting" || aliceBet != "over" {
		t.Fatalf("refused resend changed the round: phase=%q aliceBet=%q", phase, aliceBet)
	}
}

func TestDeployRetry_MineFailsThenRevealSettles(t *testing.T) {
	// Characterization of the F-0099 fix (CL-BUG-429 first half): the funding
	// broadcast succeeds and mining fails. The contract is recorded and the
	// round can still be carried through to settlement.
	isolateSessions(t)
	node := newFakeNode(t)
	node.generateFails = 1
	jar := &cookieJar{}
	game := bettingGame(t, jar)

	rec := betAs(t, jar, "alice", "over")
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "mine") {
		t.Fatalf("expected the bet to fail at mine: %d %s", rec.Code, rec.Body.String())
	}
	phase, _, _, txid, _, _ := snapshot(game)
	if phase != "deployed" || txid != stubTxid(node.sends()[0]) {
		t.Fatalf("broadcast contract not exposed: phase=%q contractTxid=%q", phase, txid)
	}

	rec = jar.send(t, handleReveal, http.MethodPost, "/api/round/reveal", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reveal after a failed deploy mine: %d %s", rec.Code, rec.Body.String())
	}
	if phase, _, _, _, _, _ := snapshot(game); phase != "complete" {
		t.Fatalf("round did not reach settlement: phase=%q", phase)
	}
}
