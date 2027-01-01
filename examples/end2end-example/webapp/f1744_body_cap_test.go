package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F-1744: only /api/compile capped its body; the game endpoints decoded
// whatever was sent.
func TestGameEndpointsCapTheRequestBody(t *testing.T) {
	body := `{"lang":"` + strings.Repeat("a", 1<<17) + `","player":"alice","choice":"over"}`
	for path, h := range map[string]http.HandlerFunc{
		"/api/init":      handleInit,
		"/api/round/bet": handleBet,
		"/api/lang":      handleLang,
	} {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: want 413 for a %d byte body, got %d %s", path, len(body), rec.Code, rec.Body.String())
		}
	}
}
