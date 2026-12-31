package runar

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// F-0584: WalletProvider cached and returned whatever the overlay service sent
// for /api/tx/<txid>/hex, and GetTransaction labelled it with the requested
// txid. A wrong or hostile overlay could answer with another well-formed
// transaction, and FromTxId adopted that transaction's script and satoshis.
// Transport errors and non-200 replies were all reported as "not found".
//
// Proves: a different, well-formed transaction is refused on the overlay path
// (and not cached), on a cache hit and in FromTxId; the matching transaction is
// still returned; malformed bodies, a dead overlay and an HTTP error each
// produce an error that says what happened. Does not prove: anything about a
// live overlay, or about the txid a wallet reports from CreateAction. Vectors
// are the Ruby F-0150 ones (cross-checked there with @bsv/sdk).

const (
	// 2-in/2-out, output 0 = 10000 sat "51".
	f0584VictimHex = "0200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		"000000000151ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b" +
		"5c5d5e5f0300000000feffffff021027000000000000015122020000000000001976a914abab" +
		"abababababababababababababababababab88ace8030000"
	f0584VictimTxid = "e2800c48c8673f5053d85747c22f4666612ab306fb91a9738b38103913f8c0f7"
	// A different, well-formed tx: output 0 = 10000 sat "52".
	f0584AttackerHex = "01000000011111111111111111111111111111111111111111111111111111111111111111" +
		"010000000100ffffffff011027000000000000015200000000"
	f0584AttackerTxid = "3245bc4ac6de07fcecb8ad314026e75439e4dbdbd4f8bfa4bf7c8c1ee3883d54"
)

func f0584Provider(t *testing.T, status int, body string) *WalletProvider {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if want := "/api/tx/" + f0584VictimTxid + "/hex"; !strings.EqualFold(r.URL.Path, want) {
			t.Errorf("overlay asked for %s, want %s", r.URL.Path, want)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return NewWalletProvider(WalletProviderOptions{Wallet: newMockWalletClient(""), OverlayUrl: srv.URL})
}

func f0584WantErr(t *testing.T, what string, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: accepted", what)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("%s: error %q does not mention %q", what, err, p)
		}
	}
}

func TestF0584_OverlayAnswerForAnotherTxIsRefusedAndNotCached(t *testing.T) {
	wp := f0584Provider(t, http.StatusOK, f0584AttackerHex)
	_, err := wp.GetRawTransaction(f0584VictimTxid)
	f0584WantErr(t, "GetRawTransaction", err, "txid mismatch", f0584AttackerTxid)
	if len(wp.txCache) != 0 {
		t.Errorf("the refused body was cached: %v", wp.txCache)
	}
	_, err = wp.GetTransaction(f0584VictimTxid)
	f0584WantErr(t, "GetTransaction", err, "txid mismatch", f0584AttackerTxid)

	artifact := makeArtifact("51", ABI{Methods: []ABIMethod{{Name: "unlock", IsPublic: true}}})
	_, err = FromTxId(artifact, f0584VictimTxid, 0, wp)
	f0584WantErr(t, "FromTxId", err, "txid mismatch")
}

func TestF0584_CacheHitForAnotherTxIsRefused(t *testing.T) {
	wp := NewWalletProvider(WalletProviderOptions{Wallet: newMockWalletClient("")})
	wp.txCache[f0584VictimTxid] = f0584AttackerHex
	_, err := wp.GetRawTransaction(f0584VictimTxid)
	f0584WantErr(t, "GetRawTransaction", err, "txid mismatch", f0584AttackerTxid)
	_, err = wp.GetTransaction(f0584VictimTxid)
	f0584WantErr(t, "GetTransaction", err, "txid mismatch", f0584AttackerTxid)
}

func TestF0584_MatchingOverlayAnswerIsReturnedAndCached(t *testing.T) {
	wp := f0584Provider(t, http.StatusOK, f0584VictimHex+"\n")
	for _, txid := range []string{f0584VictimTxid, strings.ToUpper(f0584VictimTxid)} {
		raw, err := wp.GetRawTransaction(txid)
		if err != nil || raw != f0584VictimHex {
			t.Fatalf("GetRawTransaction(%s) = %q, %v", txid, raw, err)
		}
	}
	if wp.txCache[f0584VictimTxid] != f0584VictimHex {
		t.Error("the verified body was not cached")
	}
	tx, err := wp.GetTransaction(f0584VictimTxid)
	if err != nil || tx.Outputs[0].Script != "51" || tx.Outputs[0].Satoshis != 10000 {
		t.Fatalf("GetTransaction = %+v, %v", tx, err)
	}
}

func TestF0584_MalformedOverlayBodyIsRefused(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "odd length": "0100000", "non-hex": strings.Repeat("zz", 40), "short": "0100"} {
		wp := f0584Provider(t, http.StatusOK, body)
		_, err := wp.GetRawTransaction(f0584VictimTxid)
		f0584WantErr(t, name, err, "WalletProvider.GetRawTransaction", f0584VictimTxid)
		if len(wp.txCache) != 0 {
			t.Errorf("%s: the refused body was cached", name)
		}
	}
}

func TestF0584_OverlayFailureIsReportedNotCalledNotFound(t *testing.T) {
	wp := f0584Provider(t, http.StatusServiceUnavailable, "down for maintenance")
	_, err := wp.GetRawTransaction(f0584VictimTxid)
	f0584WantErr(t, "503", err, "503")
	if strings.Contains(err.Error(), "not found") {
		t.Errorf("a 503 was reported as not found: %v", err)
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	wp = NewWalletProvider(WalletProviderOptions{Wallet: newMockWalletClient(""), OverlayUrl: url})
	_, err = wp.GetRawTransaction(f0584VictimTxid)
	f0584WantErr(t, "refused connection", err, "overlay request failed")
	if strings.Contains(err.Error(), "not found") {
		t.Errorf("a transport error was reported as not found: %v", err)
	}

	wp = f0584Provider(t, http.StatusNotFound, "")
	_, err = wp.GetRawTransaction(f0584VictimTxid)
	f0584WantErr(t, "404", err, "not found")
}
