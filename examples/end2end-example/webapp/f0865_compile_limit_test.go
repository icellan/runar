package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

// F-0865: every request started its own compiler goroutine and the deadline
// only stopped the handler waiting, so abandoned compiles piled up without
// bound. A slot is held until the compile itself returns.
func TestCompile_ActiveCompilesStayWithinTheLimit(t *testing.T) {
	origTimeout, origFn := compileTimeout, compileSourceFn
	release := make(chan struct{})
	var started, finished atomic.Int32
	t.Cleanup(func() {
		close(release)
		for finished.Load() != started.Load() {
			time.Sleep(time.Millisecond)
		}
		compileTimeout, compileSourceFn = origTimeout, origFn
	})
	compileTimeout = 10 * time.Millisecond
	compileSourceFn = func([]byte, string) (string, string, *ir.ANFProgram, []frontend.Diagnostic, error) {
		started.Add(1)
		defer finished.Add(1)
		<-release
		return "", "", nil, nil, nil
	}

	post := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handleCompile(rec, httptest.NewRequest(http.MethodPost, "/api/compile",
			bytes.NewReader([]byte(`{"lang":"ts","source":"class C {}"}`))))
		return rec
	}
	for i := 0; i < maxConcurrentCompiles+3; i++ {
		if rec := post(); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("request %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if got := int(started.Load()); got > maxConcurrentCompiles {
		t.Fatalf("%d compiles running, limit %d", got, maxConcurrentCompiles)
	}
}
