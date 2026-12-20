package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// F-1163: rpcCall used the default HTTP client with no deadline and no request
// context, and the wallet handlers call it while holding the table lock
// (game.mu). A node that accepts the connection and never answers therefore
// froze the handler, and with it every other request for that table, forever.
//
// What this proves: against an upstream that never responds, a handler that
// holds the table lock returns an error within a bound, and the lock is free
// afterwards (a second request for the same table is served). What it does not
// prove: that a slow-but-live node under the deadline still works, or that
// every handler passes its request context down (only the transaction lookup
// does; the wallet operations are bounded by the deadline alone).

func hangingUpstream(t *testing.T) {
	t.Helper()
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})
	t.Setenv("RPC_URL", srv.URL)
}

func withRPCTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := rpcTimeout
	rpcTimeout = d
	t.Cleanup(func() { rpcTimeout = old })
}

func TestRPCCallAgainstAHangingUpstreamIsBounded(t *testing.T) {
	hangingUpstream(t)
	withRPCTimeout(t, 150*time.Millisecond)

	type result struct{ err error }
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		_, err := rpcCall("getblockcount")
		done <- result{err}
	}()
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatal("a hanging upstream must produce an error")
		}
		if !strings.Contains(r.err.Error(), "RPC getblockcount") {
			t.Fatalf("the error must name the method, got: %v", r.err)
		}
		if took := time.Since(start); took > 3*time.Second {
			t.Fatalf("took %v, want about the 150ms deadline", took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rpcCall did not return: no request deadline")
	}
}

func TestHangingUpstreamDoesNotHoldTheTableLockForever(t *testing.T) {
	hangingUpstream(t)
	withRPCTimeout(t, 150*time.Millisecond)

	// handleNewGame takes the table lock and then funds the house wallet over
	// RPC, which is the first call the hanging upstream never answers.
	newGame := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/new", strings.NewReader(`{"numPlayers":1}`))
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		handleNewGame(newGame, req)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("handleNewGame did not return: the upstream RPC has no deadline and the table lock is held")
	}
	if newGame.Code != http.StatusInternalServerError {
		t.Fatalf("want a bounded 500 from the failed funding call, got %d: %s", newGame.Code, newGame.Body.String())
	}

	// The lock is free: a second request for the same table is served.
	state := httptest.NewRecorder()
	stateReq := httptest.NewRequest("GET", "/api/state", nil)
	for _, c := range newGame.Result().Cookies() {
		stateReq.AddCookie(c)
	}
	served := make(chan struct{})
	go func() {
		defer close(served)
		handleState(state, stateReq)
	}()
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("the table lock was not released after the failed RPC")
	}
	if state.Code != http.StatusOK {
		t.Fatalf("want 200 from the state read, got %d", state.Code)
	}
}
