package main

import (
	"strings"
	"testing"
)

// F-0752 (CX-BUG-116): several RPC wrappers discarded the error from decoding
// a successful JSON-RPC envelope's result. fundWallet turned a wrong-shaped
// sendtoaddress result into an empty txid with a nil error; findUTXO and
// findAllUTXOs turned an undecodable getrawtransaction result into "no output
// matching" (or an empty list with nil error); mine fed an empty address to
// generatetoaddress when getnewaddress returned the wrong shape.
//
// What these tests prove: against a stub node that answers each method with a
// well-formed envelope whose result has the wrong shape, every wrapper returns
// an error naming the RPC method and saying the result is unreadable, instead
// of a zero value with a nil error or a misleading "no output" error.
// What they do not prove: the results of a real node, or that a well-shaped
// but semantically wrong result (a txid of the wrong length, say) is caught.

const unreadable = "unreadable result"

func TestF0752_FundWallet_RejectsWrongShapedTxid(t *testing.T) {
	for name, result := range map[string]string{
		"object": `{"txid":"aa"}`,
		"number": `42`,
		"empty":  `""`,
		"short":  `"abc"`,
	} {
		t.Run(name, func(t *testing.T) {
			scriptedRPC(t, map[string]string{"sendtoaddress": result})
			txid, err := fundWallet("addr", 1.0)
			if err == nil {
				t.Fatalf("result %s accepted as txid %q", result, txid)
			}
			if !strings.Contains(err.Error(), "sendtoaddress") || !strings.Contains(err.Error(), unreadable) {
				t.Fatalf("want a sendtoaddress decoding error, got: %v", err)
			}
		})
	}
}

func TestF0752_FundWallet_AcceptsATxid(t *testing.T) {
	want := strings.Repeat("ab", 32)
	scriptedRPC(t, map[string]string{"sendtoaddress": `"` + want + `"`})
	got, err := fundWallet("addr", 1.0)
	if err != nil || got != want {
		t.Fatalf("fundWallet = %q, %v; want %q", got, err, want)
	}
}

func TestF0752_BroadcastTx_RejectsWrongShapedTxid(t *testing.T) {
	scriptedRPC(t, map[string]string{"sendrawtransaction": `{"txid":"aa"}`})
	if txid, err := broadcastTx("00"); err == nil {
		t.Fatalf("object result accepted as txid %q", txid)
	} else if !strings.Contains(err.Error(), "sendrawtransaction") || !strings.Contains(err.Error(), unreadable) {
		t.Fatalf("want a sendrawtransaction decoding error, got: %v", err)
	}
}

func TestF0752_OutputLookups_RejectUndecodableTransaction(t *testing.T) {
	scriptedRPC(t, map[string]string{"getrawtransaction": `"not an object"`})
	check := func(name string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: undecodable getrawtransaction result produced no error", name)
		}
		if !strings.Contains(err.Error(), "getrawtransaction") || !strings.Contains(err.Error(), unreadable) {
			t.Fatalf("%s: want a getrawtransaction decoding error, got: %v", name, err)
		}
	}
	_, err := findUTXO(strings.Repeat("11", 32), "51")
	check("findUTXO", err)
	_, err = findAllUTXOs(strings.Repeat("11", 32), "51")
	check("findAllUTXOs", err)
}

func TestF0752_Mine_RejectsWrongShapedAddress(t *testing.T) {
	// generate fails (unlisted -> not in table is "unlisted fails"), so mine
	// falls back to getnewaddress + generatetoaddress.
	calls := scriptedRPC(t, map[string]string{"getnewaddress": `42`, "generatetoaddress": `[]`})
	err := mine(1)
	if err == nil {
		t.Fatalf("a non-string getnewaddress result was accepted")
	}
	if !strings.Contains(err.Error(), "getnewaddress") || !strings.Contains(err.Error(), unreadable) {
		t.Fatalf("want a getnewaddress decoding error, got: %v", err)
	}
	if n := calls["generatetoaddress"].Load(); n != 0 {
		t.Fatalf("generatetoaddress was called %d time(s) with an empty address", n)
	}
}

// Round 2: shape and range of results that DO decode.
//
// json.Unmarshal of `null` into a struct succeeds without touching it, and `{}`
// decodes to an empty struct, so a node (or gateway) answering a 200 envelope
// with a null or empty result used to be taken as "a transaction with no
// outputs" / "no UTXOs" / "the node has the tx". A negative or huge `value`
// went through an unchecked float-to-uint64 conversion into a wrong amount.
//
// These tests prove: findUTXO and findAllUTXOs reject a null or {} result and
// a value that is negative, above 21e6 BTC, or not a number, naming
// getrawtransaction; a valid vout is still read (value 0.0001 -> 10000 sats);
// nodeHasTx reports txUnknown, not txKnown, for a null, empty or non-object
// result; mine rejects a generate or generatetoaddress result that is not an
// array. They do not prove anything about a real node's output.

func TestF0752_OutputLookups_RejectNullEmptyAndBadValues(t *testing.T) {
	script := "51"
	vout := func(value string) string {
		return `{"vout":[{"value":` + value + `,"n":0,"scriptPubKey":{"hex":"` + script + `"}}]}`
	}
	for name, result := range map[string]string{
		"null":           `null`,
		"empty object":   `{}`,
		"array":          `[]`,
		"negative value": vout(`-1`),
		"huge value":     vout(`1e12`),
		"over supply":    vout(`21000000.00000001`),
		"string value":   vout(`"1"`),
	} {
		t.Run(name, func(t *testing.T) {
			scriptedRPC(t, map[string]string{"getrawtransaction": result})
			txid := strings.Repeat("11", 32)
			one, err1 := findUTXO(txid, script)
			all, err2 := findAllUTXOs(txid, script)
			for fn, err := range map[string]error{"findUTXO": err1, "findAllUTXOs": err2} {
				if err == nil {
					t.Fatalf("%s accepted result %s (utxo %+v, list %v)", fn, result, one, all)
				}
				if !strings.Contains(err.Error(), "getrawtransaction") || !strings.Contains(err.Error(), unreadable) {
					t.Fatalf("%s: want a getrawtransaction decoding error, got: %v", fn, err)
				}
			}
		})
	}
}

func TestF0752_OutputLookups_ReadAValidVout(t *testing.T) {
	scriptedRPC(t, map[string]string{"getrawtransaction": `{"vout":[{"value":0.0001,"n":2,"scriptPubKey":{"hex":"51"}}]}`})
	txid := strings.Repeat("11", 32)
	u, err := findUTXO(txid, "51")
	if err != nil || u.Satoshis != 10000 || u.Vout != 2 {
		t.Fatalf("findUTXO = %+v, %v; want 10000 sats at vout 2", u, err)
	}
	all, err := findAllUTXOs(txid, "51")
	if err != nil || len(all) != 1 || all[0].Satoshis != 10000 {
		t.Fatalf("findAllUTXOs = %v, %v", all, err)
	}
}

func TestF0752_NodeHasTx_NeedsATransactionObject(t *testing.T) {
	for name, tc := range map[string]struct {
		result string
		want   txLookup
	}{
		"null":         {`null`, txUnknown},
		"empty object": {`{}`, txUnknown},
		"string":       {`"abc"`, txUnknown},
		"transaction":  {`{"txid":"aa","vout":[]}`, txKnown},
	} {
		t.Run(name, func(t *testing.T) {
			scriptedRPC(t, map[string]string{"getrawtransaction": tc.result})
			if got := nodeHasTx(strings.Repeat("11", 32)); got != tc.want {
				t.Fatalf("nodeHasTx with result %s = %d, want %d", tc.result, got, tc.want)
			}
		})
	}
}

func TestF0752_Mine_RejectsNonArrayBlockHashes(t *testing.T) {
	// generate answers with a non-array: mine must not call that mining.
	for _, result := range []string{`null`, `{"blocks":1}`, `"abc"`} {
		scriptedRPC(t, map[string]string{"generate": result})
		err := mine(1)
		if err == nil {
			t.Fatalf("generate result %s accepted as mined", result)
		}
		if !strings.Contains(err.Error(), "generate") || !strings.Contains(err.Error(), unreadable) {
			t.Fatalf("generate result %s: want a generate decoding error, got: %v", result, err)
		}
	}
	// generate fails, the fallback generatetoaddress answers with a non-array.
	scriptedRPC(t, map[string]string{"getnewaddress": `"addr"`, "generatetoaddress": `null`})
	err := mine(1)
	if err == nil || !strings.Contains(err.Error(), "generatetoaddress") || !strings.Contains(err.Error(), unreadable) {
		t.Fatalf("want a generatetoaddress decoding error, got: %v", err)
	}
	// Control: well-shaped answers still mean "mined".
	scriptedRPC(t, map[string]string{"generate": `["` + strings.Repeat("ab", 32) + `"]`})
	if err := mine(1); err != nil {
		t.Fatalf("mine with a block-hash array: %v", err)
	}
	scriptedRPC(t, map[string]string{"generate": `[]`})
	if err := mine(1); err != nil {
		t.Fatalf("mine with an empty array: %v", err)
	}
}
