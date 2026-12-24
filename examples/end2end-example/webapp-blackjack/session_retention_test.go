package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// F-0099 (CL-BUG-428, CX-BUG-114, CX-GAP-321) — session cleanup must not throw
// away the only copy of an unsettled contract's signing keys.
//
// A BlackjackBet that has not reached a recorded settle txid can only be spent
// with the player, house and oracle keys held in its GameState (N-118). The
// session map used to drop entries by age alone: the 2h TTL deleted them, and
// reaching maxSessions deleted the least recently used one. handleState minted
// a fresh session for every cookie-less GET, so 256 anonymous reads were enough
// to evict a table mid-round and strand its contract UTXOs.
//
// What these tests prove: a table with an unsettled contract survives a flood
// of cookie-less reads, a flood of session allocations, and TTL expiry, and
// still resolves from its original cookie to the same GameState and keys; a
// cookie-less read allocates nothing; when every slot holds an unsettled
// contract a new session is refused with 503 before any RPC instead of
// evicting one; a busy game (handler holds its lock) is not evicted; resolving
// a session refreshes the cookie so the browser keeps sending it past the
// original 2h MaxAge.
// Review round (3a/3c): a session stays mapped while a handler that resolved
// it is still reading its body (pinned); the TTL test presents the cookie only
// if its Max-Age outlives the idle time. Blackjack records each contract right
// after broadcast, so the webapp's broadcast-then-mine gap (3b) is absent.
// What they do not prove: anything across a process restart (the map is still
// in memory only, CX-GAP-321's restart half is open), anything on-chain, or
// that an anonymous flood cannot exhaust the unprotected slots (it can).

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

// openTable is a table whose one contract is deployed and not yet settled.
func openTable(t *testing.T, jar *cookieJar) *GameState {
	t.Helper()
	game := tableAt(t, jar, "ready")
	game.mu.Lock()
	game.Contracts = []ContractState{{PlayerIndex: 0, ContractTxid: "aa"}}
	game.mu.Unlock()
	return game
}

func (j *cookieJar) resolve(t *testing.T) *GameState {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/state", nil)
	for _, c := range j.cookies {
		req.AddCookie(c)
	}
	return sessionFor(httptest.NewRecorder(), req)
}

func assertStillOpen(t *testing.T, jar *cookieJar, game *GameState) {
	t.Helper()
	house, player := game.House, game.PlayerWallets[0]
	st := jar.state(t)
	if st["phase"] != "ready" || st["numPlayers"] != float64(1) {
		t.Fatalf("open table no longer resolves from its cookie: phase=%v numPlayers=%v",
			st["phase"], st["numPlayers"])
	}
	got := jar.resolve(t)
	if got != game || got.House != house || got.PlayerWallets[0] != player || !hasUnsettledContract(got) {
		t.Fatalf("original cookie resolves to a different GameState, keys or contract record")
	}
}

func TestSessionRetention_CookielessReadFloodKeepsOpenTable(t *testing.T) {
	isolateSessions(t)
	jar := &cookieJar{}
	game := openTable(t, jar)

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
	assertStillOpen(t, jar, game)
}

func TestSessionRetention_AllocationFloodKeepsOpenTable(t *testing.T) {
	// Independent of the no-allocation-on-GET rule: drive the allocating path
	// directly so the eviction guard itself is what keeps the table.
	isolateSessions(t)
	jar := &cookieJar{}
	game := openTable(t, jar)

	for i := 0; i < 2*maxSessions; i++ {
		if g := sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/new-game", nil)); g == nil {
			t.Fatalf("allocation %d refused with only one protected session", i)
		}
	}
	if n := sessionCount(); n > maxSessions {
		t.Fatalf("session map grew past the cap: %d", n)
	}
	assertStillOpen(t, jar, game)
}

func TestSessionRetention_TTLSkipsOpenTable(t *testing.T) {
	isolateSessions(t)
	jar := &cookieJar{}
	game := openTable(t, jar)
	settled := &cookieJar{}
	sg := tableAt(t, settled, "settlement")
	sg.mu.Lock()
	sg.Contracts = []ContractState{{ContractTxid: "bb", SettleTxid: "cc"}}
	sg.mu.Unlock()

	stale := time.Now().Add(-2 * sessionTTL)
	sessionsMu.Lock()
	sessions[jar.cookies[0].Value].seen = stale
	sessions[settled.cookies[0].Value].seen = stale
	sessionsMu.Unlock()

	sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/new-game", nil))

	sessionsMu.Lock()
	_, settledKept := sessions[settled.cookies[0].Value]
	sessionsMu.Unlock()
	if settledKept {
		t.Fatalf("TTL no longer prunes an expired settled table")
	}
	// The visitor comes back after the same idle time, with whatever cookie
	// their browser still holds.
	jar.age(2 * sessionTTL)
	assertStillOpen(t, jar, game)
}

func TestSessionRetention_FullOfOpenTablesRefuses(t *testing.T) {
	calls := stubRPC(t)
	isolateSessions(t)
	sessionsMu.Lock()
	for i := 0; i < maxSessions; i++ {
		g := &GameState{Phase: "ready", Contracts: []ContractState{{ContractTxid: "aa"}}}
		sessions[newSessionID()] = &session{state: g, seen: time.Now()}
	}
	sessionsMu.Unlock()

	rec := httptest.NewRecorder()
	handleNewGame(rec, httptest.NewRequest(http.MethodPost, "/api/new-game", strings.NewReader(`{"numPlayers":1}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("new session at a cap full of open tables: %d, want 503 (body %s)", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("refused request was still handed a session cookie")
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("refused request issued %d RPC calls", n)
	}
	if n := sessionCount(); n != maxSessions {
		t.Fatalf("refused request changed the session map: %d entries, want %d", n, maxSessions)
	}
	sessionsMu.Lock()
	for _, s := range sessions {
		if !hasUnsettledContract(s.state) {
			sessionsMu.Unlock()
			t.Fatalf("an open table was replaced")
		}
	}
	sessionsMu.Unlock()

	rec = httptest.NewRecorder()
	handleState(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state at capacity: %d", rec.Code)
	}
}

func TestSessionRetention_BusyGameIsNotEvicted(t *testing.T) {
	// Handlers hold game.mu across RPC calls (deal, settle). Pruning must
	// neither block on that lock nor evict a game mid-handler.
	isolateSessions(t)
	jar := &cookieJar{}
	game := tableAt(t, jar, "welcome")
	game.mu.Lock()
	for i := 0; i < 2*maxSessions; i++ {
		sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/new-game", nil))
	}
	game.mu.Unlock()
	if got := jar.resolve(t); got != game {
		t.Fatalf("game evicted while a handler held its lock")
	}
}

func TestSessionRetention_CookieIsRefreshed(t *testing.T) {
	// The cookie's MaxAge was set once at first contact, so the browser dropped
	// it after 2h no matter how the server retained the table.
	isolateSessions(t)
	jar := &cookieJar{}
	openTable(t, jar)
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

func TestSessionRetention_HandlerKeepsSessionAcrossBodyRead(t *testing.T) {
	// F-0099 3a: handleNewGame resolves the session, then reads the request
	// body, and only then locks the game and funds the house and player
	// wallets. While it reads, the table is idle with its lock free, so neither
	// hasUnsettledContract nor the lock marks it as live. A flood of new
	// sessions in that window used to evict it, and the handler then funded
	// keys on a table the map no longer held. (handleDeal, which deploys,
	// locks right after resolving; pinning covers it the same way.)
	calls := stubRPC(t)
	isolateSessions(t)
	jar := &cookieJar{}
	game := tableAt(t, jar, "welcome")

	pr, pw := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "/api/new-game", pr)
	for _, c := range jar.cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleNewGame(rec, req)
	}()

	// Returns once the handler is reading the body, i.e. past session lookup.
	if _, err := pw.Write([]byte(`{"numPlayers":`)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2*maxSessions; i++ {
		sessionFor(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/new-game", nil))
	}
	pw.Write([]byte(`1}`))
	pw.Close()
	<-done

	if calls.Load() == 0 {
		t.Fatalf("handler never reached the funding step: %d %s", rec.Code, rec.Body.String())
	}
	if got := jar.resolve(t); got != game {
		t.Fatalf("session was evicted while its handler was running; funding acted on an orphaned table")
	}
}
