package runar

import (
	"strings"
	"testing"
)

// F-0071: a terminal call with TerminalOutputs has no change output, so every
// satoshi the outputs do not take is miner fee. The SDK refuses a fee above
// max(50_000, 10 x estimate) unless the caller sets AllowHighFee. All seven
// SDKs use the same rule; the numbers below appear in the test of each tier.
func TestF0071_TerminalFeeBound(t *testing.T) {
	const small = "76a914" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + "88ac"
	// One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB.
	big := "6a" + strings.Repeat("00", 59_999)
	coin := func(txid string, sats int64) UTXO {
		return UTXO{Txid: strings.Repeat(txid, 32), Satoshis: sats, Script: small}
	}
	fee := func(sats int64) *UTXO { u := coin("fe", sats); return &u }

	cases := []struct {
		name     string
		contract int64
		script   string
		payout   int64
		rate     int64
		opts     CallOptions
		refused  bool
	}{
		{"floor", 51_000, small, 1_000, 100, CallOptions{}, false},
		{"above floor", 51_001, small, 1_000, 100, CallOptions{}, true},
		{"fee coin at floor", 50_000, small, 50_000, 100, CallOptions{FeeUtxo: fee(50_000)}, false},
		{"fee coin above floor", 50_000, small, 50_000, 100, CallOptions{FeeUtxo: fee(50_001)}, true},
		{"funding coins at floor", 50_000, small, 77_000, 100, CallOptions{FundingUtxos: []UTXO{coin("c1", 70_000), coin("c2", 7_000)}}, false},
		{"funding coins above floor", 50_000, small, 1, 100, CallOptions{FundingUtxos: []UTXO{coin("c1", 20_000), coin("c2", 7_000)}}, true},
		{"10x estimate", 60_071, big, 1, 100, CallOptions{}, false},
		{"above 10x estimate", 60_072, big, 1, 100, CallOptions{}, true},
		{"higher rate", 300_311, big, 1, 500, CallOptions{}, false},
		{"above higher rate", 300_312, big, 1, 500, CallOptions{}, true},
		{"rate 0", 60_071, big, 1, 0, CallOptions{}, false},
		{"above rate 0", 60_072, big, 1, 0, CallOptions{}, true},
		{"rate 1", 60_071, big, 1, 1, CallOptions{}, false},
		{"above rate 1", 60_072, big, 1, 1, CallOptions{}, true},
		{"override", 5_000_000, small, 1_000, 100, CallOptions{AllowHighFee: true}, false},
		{"dust", 1, small, 1, 100, CallOptions{}, false},
		{"dust with fee coin", 1, small, 1, 100, CallOptions{FeeUtxo: fee(20)}, false},
	}
	artifact := makeArtifact("51", ABI{Methods: []ABIMethod{{Name: "settle", IsPublic: true}}})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer, _ := NewLocalSigner(strings.Repeat("00", 31) + "03")
			provider := NewMockProvider("testnet")
			provider.SetFeeRate(tc.rate)
			c, err := FromUtxo(artifact, UTXO{Txid: strings.Repeat("d0", 32), Satoshis: tc.contract, Script: "51"})
			if err != nil {
				t.Fatal(err)
			}
			opts := tc.opts
			opts.TerminalOutputs = []TerminalOutput{{ScriptHex: tc.script, Satoshis: tc.payout}}
			_, err = c.PrepareCall("settle", nil, provider, signer, &opts)
			if !tc.refused && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.refused && (err == nil || !strings.Contains(err.Error(), "AllowHighFee")) {
				t.Fatalf("want a refusal that names AllowHighFee, got %v", err)
			}
			if tc.refused {
				if _, _, err := c.Call("settle", nil, provider, signer, &opts); err == nil || len(provider.GetBroadcastedTxs()) != 0 {
					t.Fatalf("Call must refuse before the broadcast, got %v", err)
				}
			}
		})
	}
}
