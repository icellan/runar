package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F-1744: the server had no timeouts and no handler capped its body.
func TestServerHasTimeoutsAndABodyCap(t *testing.T) {
	srv := newServer("0")
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("missing timeout: header %v read %v write %v idle %v",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}

	// A body over the cap fails to decode, so the handler refuses it even
	// though the JSON it starts is valid.
	body := `{"numPlayers":1,"pad":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/new-game", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for an oversized body, got %d %s", rec.Code, rec.Body.String())
	}
}
