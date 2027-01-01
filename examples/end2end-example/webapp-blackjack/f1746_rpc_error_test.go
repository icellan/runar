package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F-1746: a reply that was not the node's JSON-RPC error had its whole body put
// into the error, which the handlers return to the browser.
func TestRPCErrorDoesNotCarryTheNodesHTTPBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal-host-10.0.0.7 stack trace", http.StatusBadGateway)
	}))
	defer srv.Close()
	t.Setenv("RPC_URL", srv.URL)

	_, err := rpcCall("getblockcount")
	if err == nil || !strings.Contains(err.Error(), "RPC getblockcount HTTP 502") {
		t.Fatalf("want an error naming the method and status, got %v", err)
	}
	if strings.Contains(err.Error(), "internal-host") {
		t.Fatalf("the reply body reached the error: %v", err)
	}
}

// The node's own JSON-RPC message is what tells the player what went wrong; it
// stays.
func TestRPCErrorKeepsTheNodesMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"result":null,"error":{"code":-6,"message":"Insufficient funds"}}`))
	}))
	defer srv.Close()
	t.Setenv("RPC_URL", srv.URL)

	_, err := rpcCall("sendtoaddress")
	if err == nil || !strings.Contains(err.Error(), "Insufficient funds") {
		t.Fatalf("want the node's message, got %v", err)
	}
}
