package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// F-1383: rpcCall had no deadline, and the handlers call it while holding the
// game lock, so a node that accepts and never answers froze the game.
func TestRPCCallAgainstASilentNodeIsBounded(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)
	t.Setenv("RPC_URL", srv.URL)
	old := rpcTimeout
	rpcTimeout = 150 * time.Millisecond
	defer func() { rpcTimeout = old }()

	done := make(chan error, 1)
	go func() {
		_, err := rpcCall("getblockcount")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a silent node must produce an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rpcCall did not return: no request deadline")
	}
}
