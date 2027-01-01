package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// F-1745: /api/compile kept only the message of error diagnostics. The location
// and every warning (the DCE warning for a readonly property nothing reads)
// were thrown away.
func TestCompile_ReturnsDiagnosticsWithLocationsAndWarnings(t *testing.T) {
	compile := func(source string) (int, []struct {
		Severity string `json:"severity"`
		Message  string `json:"message"`
		Line     int    `json:"line"`
	}) {
		body, _ := json.Marshal(map[string]string{"lang": "ts", "source": source})
		rec := httptest.NewRecorder()
		handleCompile(rec, httptest.NewRequest(http.MethodPost, "/api/compile", bytes.NewReader(body)))
		var out struct {
			Diagnostics []struct {
				Severity string `json:"severity"`
				Message  string `json:"message"`
				Line     int    `json:"line"`
			} `json:"diagnostics"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode: %v (%s)", err, rec.Body.String())
		}
		return rec.Code, out.Diagnostics
	}

	code, diags := compile(`import { SmartContract, assert } from 'runar-lang';

export class C extends SmartContract {
  readonly used: bigint;
  readonly unused: bigint;

  constructor(used: bigint, unused: bigint) {
    super(used, unused);
    this.used = used;
    this.unused = unused;
  }

  public m(x: bigint) {
    assert(x === this.used);
  }
}
`)
	if code != http.StatusOK || len(diags) == 0 || diags[0].Severity != "warning" {
		t.Fatalf("want 200 with a warning, got %d %+v", code, diags)
	}

	code, diags = compile(`import { SmartContract, assert } from 'runar-lang';

export class C extends SmartContract {
  constructor() {
    super();
  }

  public m(x: bigint) {
    assert(x === Math.floor(x));
  }
}
`)
	if code != http.StatusBadRequest || len(diags) == 0 || diags[0].Severity != "error" || diags[0].Line != 9 {
		t.Fatalf("want 400 with an error on line 9, got %d %+v", code, diags)
	}
}
