package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F-0861: the UI was served from ./static, so the server started anywhere but
// its source directory answered 404 for every page.
func TestUIIsServedFromAnyWorkingDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	handler := newServer("0").Handler
	for path, want := range map[string]string{
		"/":              "<html",
		"/static/app.js": "restoreSession",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET %s: %d, want 200 containing %q", path, rec.Code, want)
		}
	}
}
