package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// F-0099 (CL-BUG-428, CX-BUG-114, CX-GAP-321) — session cleanup must not throw
// away the only copy of a deployed contract's signing keys.
//
// A PriceBet in phase "deployed" can only be spent with the Alice/Bob private
// keys and the oracle key held in its GameState (F-056). The session map used
// to drop entries by age alone: the 2h TTL deleted them, and reaching
// maxSessions deleted the least recently used one. handleState minted a fresh
// session for every cookie-less GET, so 256 anonymous reads were enough to
// evict a visitor mid-round and strand their contract UTXO.
//
// What these tests prove: a deployed game survives a flood of cookie-less
// reads, a flood of session allocations, and TTL expiry, and still resolves
// from its original cookie to the same GameState and keys; a cookie-less read
// allocates nothing; when every slot holds a deployed game a new session is
// refused with 503 instead of evicting one; a busy game (handler holds its
// lock) is not evicted; resolving a session refreshes the cookie so the browser
// keeps sending it past the original 2h MaxAge.
// Review round (3a/3b/3c): a session stays mapped while a handler that
// resolved it is still reading its body (pinned), so the deploy lands on the
// mapped game; a funding tx the node accepted is recorded as "deployed" even
// when mining fails, so the game is protected and reveal can settle it; the
// TTL test presents the cookie only if its Max-Age outlives the idle time.
// What they do not prove: anything across a process restart (the map is still
// in memory only, CX-GAP-321's restart half is open), anything on-chain, or
// that an anonymous flood cannot exhaust the unprotected slots (it can).

// isolateSessions runs a test against an empty session map and restores the
// shared one afterwards; other tests in the package leave sessions behind.
func isolateSessions(t *testing.T) {
	t.Helper()
	sessionsMu.Lock()
	saved := sessions
	sessions = map[string]*session{}
	sessionsMu.Unlock()
	t.Cleanup(func() {
		sessionsMu.Lock()
		sessions = saved
		sessionsMu.Unlock()
	})
}

// age drops every cookie a browser would have discarded after elapsed time:
// one whose Max-Age has run out. A test that skips this proves only that the
// server kept a game, not that the visitor can still reach it (F-0099 3c).
func (j *cookieJar) age(elapsed time.Duration) {
	kept := j.cookies[:0]
	for _, c := range j.cookies {
		if c.MaxAge < 0 || (c.MaxAge > 0 && time.Duration(c.MaxAge)*time.Second <= elapsed) {
			continue
		}
		kept = append(kept, c)
	}
	j.cookies = kept
}

func sessionCount() int {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	return len(sessions)
}

// resolve returns the GameState the jar's cookie maps to through the
// allocating path, which is what every state-changing handler uses.
func (j *cookieJar) resolve(t *testing.T) *GameState {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/state", nil)
	for _, c := range j.cookies {
		req.AddCookie(c)
	}
	return sessionFor(httptest.NewRecorder(), req)
}

func assertStillDeployed(t *testing.T, jar *cookieJar, game *GameState) {
	t.Helper()
	alice, bob := game.Alice, game.Bob
	st := jar.state(t)
	if st["phase"] != "deployed" || st["alicePubKey"] != alice.PubKeyHex {
		t.Fatalf("deployed game no longer resolves from its cookie: phase=%v alicePubKey=%v",
			st["phase"], st["alicePubKey"])
	}
	if got := jar.resolve(t); got != game || got.Alice != alice || got.Bob != bob {
		t.Fatalf("original cookie resolves to a different GameState or keypair")
	}
}

func TestSessionRetention_CookielessReadFloodKeepsDeployedGame(t *testing.T) {
	isolateSessions(t)
	jar := &cookieJar{}
	game := sessionAt(t, jar, "deployed")

	for i := 0; i < maxSessions+8; i++ {
		rec := httptest.NewRecorder()
		handleState(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("cookie-less GET %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if n := sessionCount(); n != 1 {
		t.Fatalf("cookie-less GETs allocated sessions: map holds %d, want 1", n)
	}
	assertStillDeployed(t, jar, game)
}

func TestSessionRetention_AllocationFloodKeepsDeployedGame(t *testing.T) {
	// Independent of the no-allocation-on-GET rule: drive the allocating path
	// directly so the eviction guard itself is what keeps the game.
	isolateSessions(t)
	jar := &cookieJar{}
	game := sessionAt(t, jar, "deployed")

	for i := 0; i < 2*maxSessions; i++ {
		if g := sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/lang", nil)); g == nil {
			t.Fatalf("allocation %d refused with only one protected session", i)
		}
	}
	if n := sessionCount(); n > maxSessions {
		t.Fatalf("session map grew past the cap: %d", n)
	}
	assertStillDeployed(t, jar, game)
}

func TestSessionRetention_TTLSkipsDeployedGame(t *testing.T) {
	isolateSessions(t)
	jar := &cookieJar{}
	game := sessionAt(t, jar, "deployed")
	idle := &cookieJar{}
	sessionAt(t, idle, "complete")

	stale := time.Now().Add(-2 * sessionTTL)
	sessionsMu.Lock()
	sessions[jar.cookies[0].Value].seen = stale
	sessions[idle.cookies[0].Value].seen = stale
	sessionsMu.Unlock()

	// Any allocation runs the prune.
	sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/lang", nil))

	sessionsMu.Lock()
	_, idleKept := sessions[idle.cookies[0].Value]
	sessionsMu.Unlock()
	if idleKept {
		t.Fatalf("TTL no longer prunes an expired idle game")
	}
	// The visitor comes back after the same idle time, with whatever cookie
	// their browser still holds.
	jar.age(2 * sessionTTL)
	assertStillDeployed(t, jar, game)
}

func TestSessionRetention_FullOfDeployedGamesRefuses(t *testing.T) {
	isolateSessions(t)
	sessionsMu.Lock()
	for i := 0; i < maxSessions; i++ {
		sessions[newSessionID()] = &session{state: &GameState{Phase: "deployed"}, seen: time.Now()}
	}
	sessionsMu.Unlock()

	rec := httptest.NewRecorder()
	handleLang(rec, httptest.NewRequest(http.MethodPost, "/api/lang", strings.NewReader(`{"lang":"ts"}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("new session at a cap full of deployed games: %d, want 503 (body %s)", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("refused request was still handed a session cookie")
	}
	if n := sessionCount(); n != maxSessions {
		t.Fatalf("refused request changed the session map: %d entries, want %d", n, maxSessions)
	}
	for _, s := range sessions {
		if s.state.Phase != "deployed" {
			t.Fatalf("a deployed game was replaced")
		}
	}

	// Reading state allocates nothing, so it still works at capacity.
	rec = httptest.NewRecorder()
	handleState(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state at capacity: %d", rec.Code)
	}
}

func TestSessionRetention_BusyGameIsNotEvicted(t *testing.T) {
	// A handler holds game.mu across RPC calls (deploy, settle). Pruning must
	// neither block on that lock nor evict a game mid-handler.
	isolateSessions(t)
	jar := &cookieJar{}
	game := sessionAt(t, jar, "betting")
	game.mu.Lock()
	for i := 0; i < 2*maxSessions; i++ {
		sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/lang", nil))
	}
	game.mu.Unlock()
	if got := jar.resolve(t); got != game {
		t.Fatalf("game evicted while a handler held its lock")
	}
}

func TestSessionRetention_CookieIsRefreshed(t *testing.T) {
	// The cookie's MaxAge was set once at first contact, so the browser dropped
	// it after 2h no matter how the server retained the game.
	isolateSessions(t)
	jar := &cookieJar{}
	sessionAt(t, jar, "deployed")
	id := jar.cookies[0].Value

	req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	req.AddCookie(jar.cookies[0])
	rec := httptest.NewRecorder()
	handleState(rec, req)
	issued := rec.Result().Cookies()
	if len(issued) != 1 || issued[0].Value != id || issued[0].MaxAge <= 0 {
		t.Fatalf("resolving an existing session did not refresh its cookie: %+v", issued)
	}
}

// scriptedRPC is a fake node that answers each RPC method from a table: a
// method mapped to "" fails, any other value is returned as the JSON result.
// Unlisted methods fail. It records how often each method was called.
func scriptedRPC(t *testing.T, results map[string]string) map[string]*atomic.Int64 {
	t.Helper()
	calls := map[string]*atomic.Int64{}
	for m := range results {
		calls[m] = &atomic.Int64{}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if c, ok := calls[req.Method]; ok {
			c.Add(1)
		}
		if res := results[req.Method]; res != "" {
			w.Write([]byte(`{"result":` + res + `,"error":null,"id":1}`))
			return
		}
		w.Write([]byte(`{"result":null,"error":{"code":-1,"message":"stub node"},"id":1}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("RPC_URL", srv.URL)
	return calls
}

// bettingGame is a session in phase "betting" with everything deployContract
// needs to build and sign a funding tx: an oracle key and a UTXO per wallet.
func bettingGame(t *testing.T, jar *cookieJar) *GameState {
	t.Helper()
	game := sessionAt(t, jar, "betting")
	oracle, err := newRabinKey()
	if err != nil {
		t.Fatal(err)
	}
	game.mu.Lock()
	game.Oracle = oracle
	game.Threshold = 50
	game.ContractTxid = ""
	game.AliceUTXO = &UTXO{Txid: strings.Repeat("11", 32), Vout: 0, Satoshis: 100_000_000, Script: game.Alice.P2PKH}
	game.BobUTXO = &UTXO{Txid: strings.Repeat("22", 32), Vout: 0, Satoshis: 100_000_000, Script: game.Bob.P2PKH}
	game.mu.Unlock()
	return game
}

func TestSessionRetention_HandlerKeepsSessionAcrossBodyRead(t *testing.T) {
	// F-0099 3a: handleBet resolves the session, then reads the request body,
	// and only then locks the game and deploys. While it reads, the game is in
	// "betting" with its lock free, so neither the phase nor the lock marks it
	// as live. A flood of new sessions in that window used to evict it, and the
	// handler then deployed a contract on a game the map no longer held.
	isolateSessions(t)
	calls := scriptedRPC(t, map[string]string{"sendrawtransaction": ""})
	jar := &cookieJar{}
	game := bettingGame(t, jar)

	pr, pw := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "/api/round/bet", pr)
	for _, c := range jar.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleBet(rec, req)
	}()

	// Returns once the handler is reading the body, i.e. past session lookup.
	if _, err := pw.Write([]byte(`{"player":"alice",`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2*maxSessions; i++ {
		sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/lang", nil))
	}
	pw.Write([]byte(`"choice":"over"}`))
	pw.Close()
	<-done

	if calls["sendrawtransaction"].Load() == 0 {
		t.Fatalf("handler never reached the deploy broadcast: %d %s", rec.Code, rec.Body.String())
	}
	if got := jar.resolve(t); got != game {
		t.Fatalf("session was evicted while its handler was running; the deploy acted on an orphaned game")
	}
	game.mu.Lock()
	defer game.mu.Unlock()
	if game.AliceBet != "over" {
		t.Fatalf("bet did not land on the mapped game: AliceBet=%q", game.AliceBet)
	}
}

func TestSessionRetention_BroadcastThenMineFailsKeepsGameLiveAndSpendable(t *testing.T) {
	// F-0099 3b: deployContract broadcast the funding tx, then returned on a
	// failed mine(1) before recording the contract or leaving "betting". The
	// contract was in the mempool, the game looked idle to pruning, and no
	// handler could spend it (reveal requires "deployed").
	isolateSessions(t)
	const txid = `"` + "ab" + "cdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd" + `"`
	calls := scriptedRPC(t, map[string]string{
		"sendrawtransaction": txid,
		"generate":           "",
		"getnewaddress":      "",
	})
	jar := &cookieJar{}
	game := bettingGame(t, jar)

	rec := jar.send(t, handleBet, http.MethodPost, "/api/round/bet", []byte(`{"player":"alice","choice":"over"}`))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "mine") {
		t.Fatalf("expected the bet to fail at mine: %d %s", rec.Code, rec.Body.String())
	}

	game.mu.Lock()
	phase, recorded := game.Phase, game.ContractTxid
	game.mu.Unlock()
	if recorded != strings.Trim(txid, `"`) || phase != "deployed" {
		t.Fatalf("broadcast contract not recorded: phase=%q contractTxid=%q", phase, recorded)
	}

	sessionsMu.Lock()
	live := sessionHoldsLiveKeys(sessions[jar.cookies[0].Value])
	sessionsMu.Unlock()
	if !live {
		t.Fatalf("a game with a broadcast contract is not protected from eviction")
	}

	// Reveal must be able to run from this state: it gets past the phase check
	// and broadcasts the settle spend (the stub then fails its mine).
	rec = jar.send(t, handleReveal, http.MethodPost, "/api/round/reveal", nil)
	if strings.Contains(rec.Body.String(), "contract not deployed") {
		t.Fatalf("reveal refused the broadcast contract: %s", rec.Body.String())
	}
	if n := calls["sendrawtransaction"].Load(); n != 2 {
		t.Fatalf("reveal did not broadcast a settle spend (sendrawtransaction calls: %d, body %s)", n, rec.Body.String())
	}
}
