package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/frontend"
	"github.com/icellan/runar/compilers/go/ir"
)

// F-0725 (CL-BUG-427): handleCompile ran compileSourceFn on a bare goroutine.
// net/http recovers a panic only on the handler goroutine, so a panic in the
// compiler (parse, validate, typecheck, constant folding, the peephole pass
// and others are not wrapped by the compiler library) on that goroutine
// terminated the whole process, taking every visitor's in-memory wallet and
// oracle keys with it.
//
// What this test proves: when the compile function panics, handleCompile
// answers with a 5xx JSON error saying the compiler panicked and this
// process keeps running (before the fix the unrecovered panic aborts the
// whole test binary).
// What it does not prove: that no compiler input panics, or that the
// panicking goroutine's partial work is cleaned up; only that the panic is
// contained to one failed request.

func TestCompile_CompilerPanicIsAnErrorResponseNotACrash(t *testing.T) {
	origFn := compileSourceFn
	t.Cleanup(func() { compileSourceFn = origFn })
	compileSourceFn = func(src []byte, filename string) (string, string, *ir.ANFProgram, []frontend.Diagnostic, error) {
		var m map[string]int
		m["boom"] = 1 // runtime panic: assignment to entry in nil map
		return "", "", nil, nil, nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/compile",
		strings.NewReader(`{"lang":"ts","source":"class X {}"}`))
	rec := httptest.NewRecorder()
	handleCompile(rec, req)

	if rec.Code < 400 || rec.Code >= 600 {
		t.Fatalf("want a 4xx/5xx status, got %d (%s)", rec.Code, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("response is not a JSON error: %v (%s)", err, rec.Body.String())
	}
	if !strings.Contains(body["error"], "compiler panic") {
		t.Fatalf("want an error mentioning the compiler panic, got %q", body["error"])
	}
}
