package helpers

import "testing"

// F-0786: GetTransaction and FundFromCoinbase converted BTC amounts with
// int64(btc * 1e8), which truncates toward zero. 0.00007 BTC is 6999.999...
// in binary floating point, so the helper reported 6999 satoshis (GetUtxos
// already rounded). A reconnected contract then carried the wrong amount into
// its sighash preimage.
//
// Proves: GetTransaction (against a stub node) reports exact satoshi amounts
// for values whose float product falls just below the integer, and btcToSats
// rounds the classic 0.1+0.2 style sums. Does not prove the Java helper (see
// RpcProvider.satoshisFromAmount, whose rounding was already correct).

func TestF0786_GetTransaction_RoundsBTCToSatoshis(t *testing.T) {
	stubNode(t, map[string]string{
		"getrawtransaction": `{"result":{"hex":"00","vout":[` +
			`{"value":0.00007,"scriptPubKey":{"hex":"51"}},` +
			`{"value":0.29,"scriptPubKey":{"hex":"52"}},` +
			`{"value":50.0,"scriptPubKey":{"hex":"53"}}]},"error":null}`,
	})

	tx, err := NewRPCProvider().GetTransaction("ab")
	if err != nil {
		t.Fatalf("GetTransaction: %v", err)
	}
	want := []int64{7000, 29000000, 5000000000}
	if len(tx.Outputs) != len(want) {
		t.Fatalf("got %d outputs, want %d", len(tx.Outputs), len(want))
	}
	for i, w := range want {
		if tx.Outputs[i].Satoshis != w {
			t.Errorf("output %d: Satoshis = %d, want %d", i, tx.Outputs[i].Satoshis, w)
		}
	}
}

func TestF0786_btcToSats(t *testing.T) {
	cases := []struct {
		btc  float64
		want int64
	}{
		{0.00007, 7000},
		{0.1 + 0.2, 30000000},
		{0.29, 29000000},
		{1.0, 100000000},
		{0.00000001, 1},
		{0, 0},
	}
	for _, c := range cases {
		if got := btcToSats(c.btc); got != c.want {
			t.Errorf("btcToSats(%v) = %d, want %d", c.btc, got, c.want)
		}
	}
}
